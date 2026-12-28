import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from './index.js';

/** Internal #128 trial only. The dedicated schema is supplied by tests, not by
 * production migrations. Registration alone never creates this permission. */
export interface HypervDirectPermit {
  readonly id: string;
  readonly humanId: string;
  readonly host: string;
  readonly guest: string;
  readonly organizationId: number;
  readonly installationId: number;
  readonly repositoryId: number;
  readonly validFrom: number;
  readonly validUntil: number;
  readonly maxTtl: number;
  readonly authorityReference: string;
}
export interface HypervDirectAuthority {
  /** Must authenticate this instance's Human and their explicit decision for the
   * exact registration IDs, fixed read scope and period. Not a JSON parser. */
  confirm(candidate: unknown): Promise<Evidence<HypervDirectPermit>>;
  withdraw(candidate: unknown): Promise<Evidence<{ readonly humanId: string; readonly permitId: string }>>;
}
export interface DirectBasis {
  readonly permit: HypervDirectPermit;
  readonly bindingId: string;
  readonly githubUserId: number;
  readonly linkedAt: number;
}
const text = (s: unknown): s is string => typeof s === 'string' && s.trim() === s && s.length > 0;
const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
const id = (n: number): boolean => Number.isSafeInteger(n) && n > 0;

export class HypervDirectStore {
  constructor(private readonly db: StoreDatabase, private readonly authority: HypervDirectAuthority) {}

  async confirm(candidate: unknown): Promise<boolean> {
    const confirmed = structuredClone(await this.authority.confirm(structuredClone(candidate)));
    if (confirmed.status !== 'verified') return false;
    const p = confirmed.value;
    if (![p.id, p.humanId, p.host, p.guest, p.authorityReference].every(text)
      || ![p.organizationId, p.installationId, p.repositoryId].every(id)
      || !time(p.validFrom) || !time(p.validUntil) || p.validUntil <= p.validFrom
      || !id(p.maxTtl) || p.maxTtl > 3600) return false;
    const result = await this.db.prepare(`INSERT INTO hyperv_direct_permits
      (id, human_id, host_id, guest_id, organization_id, installation_id, repository_id,
        valid_from, valid_until, max_ttl, authority_reference)
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (
        SELECT 1 FROM hyperv_guests g JOIN hyperv_hosts h ON h.id = g.host_id
        WHERE g.id = ? AND h.id = ? AND h.human_id = ? AND g.revoked_at IS NULL AND h.revoked_at IS NULL
          AND h.created_at <= ? AND g.created_at <= ? AND (SELECT count(*) FROM humans) = 1
      ) RETURNING id`).bind(p.id, p.humanId, p.host, p.guest, p.organizationId, p.installationId, p.repositoryId,
        p.validFrom, p.validUntil, p.maxTtl, p.authorityReference, p.guest, p.host, p.humanId, p.validFrom, p.validFrom).all();
    return result.results.length === 1;
  }

  async withdraw(candidate: unknown, now: number): Promise<boolean> {
    if (!time(now)) return false;
    const confirmed = structuredClone(await this.authority.withdraw(structuredClone(candidate)));
    if (confirmed.status !== 'verified') return false;
    const result = await this.db.prepare(`UPDATE hyperv_direct_permits SET revoked_at = ?
      WHERE id = ? AND human_id = ? AND revoked_at IS NULL AND valid_from <= ? RETURNING id`)
      .bind(now, confirmed.value.permitId, confirmed.value.humanId, now).all();
    return result.results.length === 1;
  }

  async basis(permitId: string, now: number): Promise<DirectBasis | null> {
    const { results } = await this.db.prepare(`SELECT * FROM hyperv_direct_live WHERE id = ? AND valid_from <= ? AND valid_until > ?`)
      .bind(permitId, now, now).all<{
        id: string; human_id: string; host_id: string; guest_id: string; organization_id: number;
        installation_id: number; repository_id: number; valid_from: number; valid_until: number;
        max_ttl: number; authority_reference: string; binding_id: string; github_user_id: number; linked_at: number;
      }>();
    const p = results[0];
    return p ? { permit: { id: p.id, humanId: p.human_id, host: p.host_id, guest: p.guest_id,
      organizationId: p.organization_id, installationId: p.installation_id, repositoryId: p.repository_id,
      validFrom: p.valid_from, validUntil: p.valid_until, maxTtl: p.max_ttl, authorityReference: p.authority_reference },
      bindingId: p.binding_id, githubUserId: p.github_user_id, linkedAt: p.linked_at } : null;
  }

  /** One statement orders permission/registration/unlink withdrawal against claim.
   * A confirmed claim is never released, even if no provider result is received. */
  async claim(issuanceId: string, basis: DirectBasis, request: { readonly id: string; readonly digest: string; readonly challenge: string },
    until: number, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO hyperv_direct_issuances
      (id, permit_id, request_id, request_digest, challenge, binding_id, github_user_id, linked_at, valid_until, claimed_at, state)
      SELECT ?, id, ?, ?, ?, binding_id, github_user_id, linked_at, ?, ?, 'claimed'
      FROM hyperv_direct_live WHERE id = ? AND binding_id = ? AND github_user_id = ? AND linked_at = ?
        AND valid_from <= ? AND valid_until >= ? AND ? > ?
      ON CONFLICT DO NOTHING RETURNING id`)
      .bind(issuanceId, request.id, request.digest, request.challenge, until, now, basis.permit.id,
        basis.bindingId, basis.githubUserId, basis.linkedAt, now, until, until, now).all();
    return results.length === 1;
  }

  async result(id: string, state: 'issued' | 'unknown' | 'failed', expiresAt: number | null, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE hyperv_direct_issuances SET state = ?, expires_at = ?, result_at = ?
      WHERE id = ? AND state = 'claimed' RETURNING id`).bind(state, expiresAt, now, id).all();
    return results.length === 1;
  }

  /** This is the final database authorization point, not proof of network receipt. */
  async deliver(id: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE hyperv_direct_issuances SET state = 'delivered', delivered_at = ?
      WHERE id = ? AND state = 'issued' AND withheld_reason IS NULL AND revocation = 'not_requested'
        AND expires_at > ? AND valid_until > ? AND EXISTS (
        SELECT 1 FROM hyperv_direct_live b WHERE b.id = permit_id AND b.valid_from <= ? AND b.valid_until > ?
          AND b.binding_id = hyperv_direct_issuances.binding_id AND b.github_user_id = hyperv_direct_issuances.github_user_id
          AND b.linked_at = hyperv_direct_issuances.linked_at
      ) RETURNING id`).bind(now, id, now, now, now, now).all();
    return results.length === 1;
  }

  async withhold(id: string, reason: string): Promise<void> {
    await this.db.prepare(`UPDATE hyperv_direct_issuances SET withheld_reason = ? WHERE id = ? AND state = 'issued'`)
      .bind(reason, id).all();
  }

  async revocation(id: string, result: 'requested' | 'confirmed' | 'failed' | 'unknown'): Promise<void> {
    await this.db.prepare(`UPDATE hyperv_direct_issuances SET revocation = ? WHERE id = ?`).bind(result, id).all();
  }
}
