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
/** An authenticated Console Session. It authorizes recording a decision, never issuance. */
export interface HypervDirectPermitActor { readonly sessionId: string; readonly humanId: string }
export type HypervDirectPermitOutcome = 'done' | 'forbidden' | 'conflict';

const insertAction = `INSERT INTO hyperv_direct_permit_actions
  (id, permit_id, human_session_id, kind, occurred_at, confirmation_version)`;

/** Internal #190 trial only; its schema is supplied by tests. Triggers are the final
 * boundary for the actor, target, permit and audit. Other failures are thrown and
 * leave nothing recorded. */
export class HypervDirectPermitStore {
  constructor(private readonly db: StoreDatabase) {}

  confirm(actor: HypervDirectPermitActor, t: HypervDirectPermitTarget, now: number): Promise<HypervDirectPermitOutcome> {
    const action = crypto.randomUUID();
    return this.commit([
      // A changed link records nothing here, so the permit below is refused.
      this.db.prepare(`${insertAction} SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (
          SELECT 1 FROM github_installation_bindings b JOIN github_accounts a ON a.human_id = b.bound_by
          WHERE b.id = ? AND b.installation_id = ? AND b.organization_id = ? AND b.unbound_at IS NULL
            AND a.human_id = ? AND a.linked_github_user_id = ?)`)
        .bind(action, t.permitId, actor.sessionId, 'confirm', now, 'explicit-direct-read-permit-v1',
          t.bindingId, t.installationId, t.organizationId, actor.humanId, t.githubUserId),
      this.db.prepare(`INSERT INTO hyperv_direct_permits
        (id, human_id, host_id, guest_id, organization_id, installation_id, repository_id,
          valid_from, valid_until, max_ttl, authority_reference) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(t.permitId, actor.humanId, t.host, t.guest, t.organizationId, t.installationId, t.repositoryId,
          now, t.validUntil, t.maxTtl, action),
    ]);
  }

  withdraw(actor: HypervDirectPermitActor, permitId: string, now: number): Promise<HypervDirectPermitOutcome> {
    return this.commit([this.db.prepare(`${insertAction} VALUES (?, ?, ?, ?, ?, ?)`)
      .bind(crypto.randomUUID(), permitId, actor.sessionId, 'withdraw', now, 'explicit-direct-permit-withdrawal-v1')]);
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
