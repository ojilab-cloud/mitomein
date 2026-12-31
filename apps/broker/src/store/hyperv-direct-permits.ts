import type { StoreDatabase } from './index.js';

/** What the Human saw and confirmed. The start is the Broker's commit time. */
export interface HypervDirectPermitTarget {
  readonly permitId: string;
  readonly host: string;
  readonly guest: string;
  readonly organizationId: number;
  readonly installationId: number;
  readonly repositoryId: number;
  readonly bindingId: string;
  readonly githubUserId: number;
  readonly validUntil: number;
  readonly maxTtl: number;
}
/** What the Human agreed to. Only v2 consents to issuing IATs; a v1 permit never does. */
export type HypervDirectPermitConsent = { readonly confirmation: 'explicit-direct-read-permit-v1' }
  /** Counts issuance attempts, including failed ones and those with an unknown result. */
  | { readonly confirmation: 'explicit-direct-iat-issuance-v2'; readonly maxIssuances: 1 };
/** An authenticated Console Session. It authorizes recording a decision, never issuance. */
export interface HypervDirectPermitActor { readonly sessionId: string; readonly humanId: string }
export type HypervDirectPermitOutcome = 'done' | 'forbidden' | 'conflict';
/** `invalidated`: a registration or the GitHub link is no longer the confirmed one.
 * Every state except `active` is final, and `active` does not promise issuance. */
export type HypervDirectPermitState = 'active' | 'withdrawn' | 'expired' | 'invalidated';
export interface ConsoleHypervDirectPermit extends Omit<HypervDirectPermitTarget, 'permitId'> {
  readonly id: string;
  readonly validFrom: number;
  readonly revokedAt: number | null;
  readonly confirmation: HypervDirectPermitConsent['confirmation'];
  /** Null for v1, which allows no issuance. */
  readonly maxIssuances: number | null;
  readonly state: HypervDirectPermitState;
}

const insertAction = `INSERT INTO hyperv_direct_permit_actions
  (id, permit_id, human_session_id, kind, occurred_at, confirmation_version)`;
const withinLimit = 'WHERE (SELECT count(*) FROM hyperv_direct_live WHERE human_id = ? AND valid_until > ?) < ?';

/** Triggers of migrations 0016 and 0018 are the final boundary for the actor, target, link,
 * permit and audit. Other failures are thrown and leave nothing recorded. */
export class HypervDirectPermitStore {
  constructor(private readonly db: StoreDatabase) {}

  /** `maxActive` counts permits of either confirmation that still hold at `now`, in the same transaction. */
  confirm(actor: HypervDirectPermitActor, consent: HypervDirectPermitConsent, t: HypervDirectPermitTarget, now: number, maxActive: number): Promise<HypervDirectPermitOutcome> {
    const action = crypto.randomUUID();
    const recorded = consent.confirmation === 'explicit-direct-iat-issuance-v2'
      ? this.db.prepare(`INSERT INTO hyperv_direct_issuance_confirmations
        (id, permit_id, human_session_id, occurred_at, confirmation_version, max_issuances) SELECT ?, ?, ?, ?, ?, ? ${withinLimit}`)
        .bind(action, t.permitId, actor.sessionId, now, consent.confirmation, consent.maxIssuances, actor.humanId, now, maxActive)
      : this.db.prepare(`${insertAction} SELECT ?, ?, ?, ?, ?, ? ${withinLimit}`)
        .bind(action, t.permitId, actor.sessionId, 'confirm', now, consent.confirmation, actor.humanId, now, maxActive);
    return this.commit([
      // At the limit no confirmation is recorded, so the permit below lacks its confirmation.
      recorded,
      this.db.prepare(`INSERT INTO hyperv_direct_permits
        (id, human_id, host_id, guest_id, organization_id, installation_id, repository_id, binding_id, github_user_id,
          unlink_count, valid_from, valid_until, max_ttl, authority_reference)
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, count(*), ?, ?, ?, ? FROM github_identity_unlinks WHERE human_id = ?`)
        .bind(t.permitId, actor.humanId, t.host, t.guest, t.organizationId, t.installationId, t.repositoryId,
          t.bindingId, t.githubUserId, now, t.validUntil, t.maxTtl, action, actor.humanId),
    ]);
  }

  withdraw(actor: HypervDirectPermitActor, permitId: string, now: number): Promise<HypervDirectPermitOutcome> {
    return this.commit([this.db.prepare(`${insertAction} VALUES (?, ?, ?, ?, ?, ?)`)
      .bind(crypto.randomUUID(), permitId, actor.sessionId, 'withdraw', now, 'explicit-direct-permit-withdrawal-v1')]);
  }

  /** Includes ended permits; the page must not derive a state from other lists. */
  async list(humanId: string, now: number): Promise<readonly ConsoleHypervDirectPermit[]> {
    const { results } = await this.db.prepare(`SELECT p.id, p.host_id AS host, p.guest_id AS guest,
      p.organization_id AS organizationId, p.installation_id AS installationId, p.repository_id AS repositoryId,
      p.binding_id AS bindingId, p.github_user_id AS githubUserId, p.valid_from AS validFrom, p.valid_until AS validUntil,
      p.max_ttl AS maxTtl, p.revoked_at AS revokedAt,
      coalesce(c.confirmation_version, 'explicit-direct-read-permit-v1') AS confirmation, c.max_issuances AS maxIssuances,
      CASE WHEN p.revoked_at IS NOT NULL THEN 'withdrawn' WHEN p.valid_until <= ? THEN 'expired'
        WHEN EXISTS (SELECT 1 FROM hyperv_direct_live l WHERE l.id = p.id) THEN 'active' ELSE 'invalidated' END AS state
      FROM hyperv_direct_permits p LEFT JOIN hyperv_direct_issuance_confirmations c
        ON c.permit_id = p.id AND c.id = p.authority_reference WHERE p.human_id = ? ORDER BY p.valid_from, p.id`)
      .bind(now, humanId).all<ConsoleHypervDirectPermit>();
    return results;
  }

  private async commit(statements: Parameters<NonNullable<StoreDatabase['batch']>>[0]): Promise<HypervDirectPermitOutcome> {
    if (!this.db.batch) throw new Error('Atomic permit decision unavailable');
    try {
      await this.db.batch(statements);
      return 'done';
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      if (message.includes('direct permit action: forbidden actor')) return 'forbidden';
      if (/direct permit action: (target conflict|missing confirmation)/.test(message)) return 'conflict';
      throw error;
    }
  }
}
