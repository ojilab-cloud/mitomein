import type { WithheldReason } from '../domain/credential-delivery.js';

/** D1's prepare/bind/all subset; tests execute these exact statements in node:sqlite. */
export interface StoreStatement {
  bind(...values: (string | number | null)[]): StoreStatement;
  all<T>(): Promise<{ results: T[] }>;
}
export interface StoreDatabase {
  prepare(sql: string): StoreStatement;
  /** D1 executes a batch atomically. Mutations requiring this fail closed without it. */
  batch?(statements: StoreStatement[]): Promise<unknown>;
}

export type IssuanceState = 'claimed' | 'issued' | 'unknown' | 'failed' | 'delivered';
export type RevocationState = 'not_requested' | 'requested' | 'confirmed' | 'failed' | 'unknown';
export type RevocationActor = 'broker' | 'recipient';
/** The authenticated Human and the authority basis checked by the caller at revocation time. */
export interface BasisRevocationActor {
  humanId: string;
  authorityReference: string;
  humanSessionId: string;
}
export type { WithheldReason };
export interface IssuanceStatus {
  grantId: string;
  validUntil: number | null;
  claimCount: number;
  maxIssuances: number;
  issuances: {
    issuanceId: string;
    acquisitionId: string;
    state: IssuanceState;
    claimedAt: number;
    providerResultAt: number | null;
    expiresAt: number | null;
    possiblyValidUntil: number | null;
    withheldReason: WithheldReason | null;
    revocation: { state: RevocationState; actor: RevocationActor | null; updatedAt: number | null };
  }[];
}

/** Internal persistence boundary, not authentication or policy evaluation.
 * Callers must authenticate, evaluate the complete scope and supply trusted time.
 * No method accepts or persists provider tokens, cookie values or private keys.
 */
export class BrokerStore {
  constructor(private readonly db: StoreDatabase) {}

  protected async change(sql: string, values: (string | number | null)[]): Promise<boolean> {
    const result = await this.db.prepare(sql).bind(...values).all();
    return result.results.length === 1;
  }

  /** Only invoke after verifying signature and retention against configured signature limits. */
  consumeNonce(sessionId: string, nonce: string, retainUntil: number, now: number): Promise<boolean> {
    return this.change(`INSERT INTO used_nonces (session_id, nonce, retain_until)
      SELECT ?, ?, ? WHERE ? > ? AND EXISTS (
        SELECT 1 FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
        WHERE w.id = ? AND h.kind = 'cli' AND w.revoked_at IS NULL AND h.revoked_at IS NULL
          AND w.expires_at > ? AND h.expires_at > ?
      ) ON CONFLICT (session_id, nonce) DO NOTHING RETURNING session_id`,
    [sessionId, nonce, retainUntil, retainUntil, now, sessionId, now, now]);
  }

  /** Invalid transitions abort. Recipient authentication remains the caller's responsibility. */
  recordRevocation(
    id: string, result: Exclude<RevocationState, 'not_requested'>, actor: RevocationActor,
    now: number, sessionId: string | null,
  ): Promise<boolean> {
    return this.change(`UPDATE archived_issuances SET revocation_state = ?, revocation_actor = ?, revocation_updated_at = ?
      WHERE id = ? AND (? = 'broker' OR EXISTS (
        SELECT 1 FROM grants g JOIN permission_requests r ON r.id = g.request_id
        WHERE g.id = archived_issuances.grant_id AND r.session_id = ?
      )) RETURNING id`, [result, actor, now, id, actor, sessionId]);
  }

  /** Read-only historical status, not permission to issue. NULL means no live basis.
   * GitHub's maximum lifetime is 3600 seconds; unknown issuance stays fail closed (H7).
   */
  async issuanceStatus(grantId: string, sessionId: string): Promise<IssuanceStatus | null> {
    // One statement gives a consistent snapshot even if revocation races this read.
    const { results } = await this.db.prepare(`SELECT g.id AS grantId, b.valid_until AS validUntil,
      g.claim_count AS claimCount, g.max_issuances AS maxIssuances,
      i.id AS issuanceId, i.acquisition_id AS acquisitionId, i.state, i.claimed_at AS claimedAt,
      i.provider_result_at AS providerResultAt, i.provider_expires_at AS expiresAt,
      CASE WHEN i.state IN ('issued', 'delivered') THEN i.provider_expires_at
        WHEN i.state = 'unknown' THEN i.provider_result_at + 3600 END AS possiblyValidUntil,
      i.withheld_reason AS withheldReason, i.revocation_state AS revocationState,
      i.revocation_actor AS revocationActor, i.revocation_updated_at AS revocationUpdatedAt
      FROM grants g JOIN permission_requests r ON r.id = g.request_id
      LEFT JOIN live_grant_basis b ON b.grant_id = g.id
      LEFT JOIN issuances i ON i.grant_id = g.id
      WHERE g.id = ? AND r.session_id = ? ORDER BY i.claimed_at, i.id`)
      .bind(grantId, sessionId).all<{
        grantId: string; validUntil: number | null; claimCount: number; maxIssuances: number;
        issuanceId: string | null; acquisitionId: string; state: IssuanceState; claimedAt: number;
        providerResultAt: number | null; expiresAt: number | null; possiblyValidUntil: number | null;
        withheldReason: WithheldReason | null; revocationState: RevocationState;
        revocationActor: RevocationActor | null; revocationUpdatedAt: number | null;
      }>();
    const grant = results[0];
    if (!grant) return null;
    return { grantId: grant.grantId, validUntil: grant.validUntil, claimCount: grant.claimCount,
      maxIssuances: grant.maxIssuances, issuances: results.flatMap(row => row.issuanceId === null ? [] : [{
        issuanceId: row.issuanceId, acquisitionId: row.acquisitionId, state: row.state, claimedAt: row.claimedAt,
        providerResultAt: row.providerResultAt, expiresAt: row.expiresAt, possiblyValidUntil: row.possiblyValidUntil,
        withheldReason: row.withheldReason, revocation: { state: row.revocationState,
          actor: row.revocationActor, updatedAt: row.revocationUpdatedAt },
      }]) };
  }

  /** Authorization to revoke is checked upstream. Revocations never revive an old basis. */
  revoke(kind: 'grant' | 'policy' | 'request_approval' | 'human_session' | 'workload_session', id: string, now: number, actor: BasisRevocationActor): Promise<boolean> {
    const tables = {
      grant: ['grants', 'id'], policy: ['delegation_policies', 'id'],
      request_approval: ['request_approvals', 'request_id'],
      human_session: ['human_sessions', 'id'], workload_session: ['workload_sessions', 'id'],
    } as const;
    const [table, key] = tables[kind];
    return this.change(`INSERT INTO revocations
      (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
      SELECT ?, ?, ?, ?, ?, ? FROM ${table} WHERE ${key} = ? AND revoked_at IS NULL
      RETURNING target_id`, [kind, id, actor.humanId, actor.authorityReference, actor.humanSessionId, now, id]);
  }
}
