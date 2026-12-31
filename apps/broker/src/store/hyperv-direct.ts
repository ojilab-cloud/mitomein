import { base64urlEncode } from '@mitomein/base64url';
import type { Evidence } from '../domain/policy.js';
import type { ProbeRevocation } from '../github/owner.js';
import type { StoreDatabase } from './index.js';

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
  /** Must authenticate which exact permission and registrations are requested;
   * an unsigned client selector is not evidence. */
  challenge(candidate: unknown, now: number): Promise<Evidence<HypervDirectChallengeRequest>>;
}
export interface HypervDirectChallengeTarget {
  readonly permitId: string;
  readonly humanId: string;
  readonly host: string;
  readonly guest: string;
}
export interface HypervDirectChallengeRequest extends HypervDirectChallengeTarget, SignedNonce {}
export interface SignedNonce {
  /** Digest of the nonce covered by the request's signature. */
  readonly nonceHash: string;
  /** First second at which the same signature can no longer be accepted,
   * including allowed skew. Not the challenge's own deadline. */
  readonly signatureUntil: number;
  /** Retain across changes to the configured skew, without extending acceptance. */
  readonly nonceUntil: number;
}
export interface DirectBasis {
  readonly permit: HypervDirectPermit;
  readonly bindingId: string;
  readonly githubUserId: number;
  /** Append-only unlink history. Only this tells a relink of the same user from a
   * reconfirmation, so every product unlink must go through that history. */
  readonly unlinkCount: number;
}
/** A challenge row read back, still unused at that moment. */
export interface HypervDirectChallenged {
  readonly basis: DirectBasis;
  readonly issuedAt: number;
  readonly until: number;
}
export type HypervDirectWithheldReason = 'scope-mismatch' | 'expiry-out-of-range' | 'environment-changed' | 'basis-changed';
/** Limit for collecting the guest signature and host evidence. */
const challengeLifetime = 60;
const text = (s: unknown): s is string => typeof s === 'string' && s.trim() === s && s.length > 0;
export const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
const id = (n: number): boolean => Number.isSafeInteger(n) && n > 0;

/** The view holding the permits a ledger may issue on. Every step reads it again.
 * `hyperv_direct_trial_live` exists only in test schemas and holds only fixtures. */
export type HypervDirectBasisView = 'hyperv_direct_issuable' | 'hyperv_direct_trial_live';

/** The statements of migration 0019, shared by the product and the #128 trial. */
export class HypervDirectLedger {
  constructor(protected readonly db: StoreDatabase, private readonly view: HypervDirectBasisView) {}

  /** Requires a live basis when issued. A later withdrawal, removal or unlink is
   * caught by the lookup and claim, not by this statement. The same statement
   * records the signed nonce, so one signature yields at most one challenge. */
  protected async issueChallenge(t: HypervDirectChallengeRequest, verifiedAt: number, now: number): Promise<{ readonly challenge: string; readonly expiresAt: number } | null> {
    if (![t.permitId, t.humanId, t.host, t.guest, t.nonceHash].every(text) || !time(now) || !time(now + challengeLifetime)
      || !time(verifiedAt) || now < verifiedAt || !time(t.signatureUntil) || t.signatureUntil <= now
      || !time(t.nonceUntil) || t.nonceUntil < t.signatureUntil) return null;
    // Expired rows grant nothing; bounded cleanup only limits retention.
    await this.db.prepare(`DELETE FROM hyperv_direct_challenges WHERE challenge IN
      (SELECT challenge FROM hyperv_direct_challenges WHERE expires_at <= ? ORDER BY expires_at LIMIT 100)`).bind(now).all();
    const challenge = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const { results } = await this.db.prepare(`INSERT INTO hyperv_direct_challenges
      (challenge, permit_id, binding_id, github_user_id, unlink_count, issued_at, expires_at, request_nonce, request_until)
      SELECT ?, id, binding_id, github_user_id, unlink_count, ?, min(?, valid_until), ?, ? FROM ${this.view} l
      WHERE id = ? AND human_id = ? AND host_id = ? AND guest_id = ? AND valid_from <= ? AND valid_until > ?
        AND NOT EXISTS (SELECT 1 FROM hyperv_direct_challenge_clocks k WHERE k.permit_id = l.id AND k.accepted_at > ?)
        AND NOT EXISTS (SELECT 1 FROM hyperv_direct_challenge_nonces n WHERE n.permit_id = l.id AND n.nonce_hash = ?)
      RETURNING expires_at`).bind(challenge, now, now + challengeLifetime, t.nonceHash, t.nonceUntil,
        t.permitId, t.humanId, t.host, t.guest, now, now, now, t.nonceHash)
      .all<{ expires_at: number }>();
    return results[0] ? { challenge, expiresAt: results[0].expires_at } : null;
  }

  /** The unverified challenge is only a lookup key. The permission, registrations
   * and deadline come from its row; the caller must still verify the signed copy. */
  async challenged(challenge: string, now: number): Promise<HypervDirectChallenged | null> {
    const { results } = await this.db.prepare(`SELECT l.*, c.issued_at AS challenge_from, c.expires_at AS challenge_until
      FROM hyperv_direct_challenges c JOIN ${this.view} l ON l.id = c.permit_id AND l.binding_id = c.binding_id
        AND l.github_user_id = c.github_user_id AND l.unlink_count = c.unlink_count
      WHERE c.challenge = ? AND c.issued_at <= ? AND c.expires_at > ? AND l.valid_from <= ? AND l.valid_until > ?`)
      .bind(challenge, now, now, now, now).all<{
        id: string; human_id: string; host_id: string; guest_id: string; organization_id: number;
        installation_id: number; repository_id: number; valid_from: number; valid_until: number;
        max_ttl: number; authority_reference: string; binding_id: string; github_user_id: number;
        unlink_count: number; challenge_from: number; challenge_until: number;
      }>();
    const p = results[0];
    return p ? { issuedAt: p.challenge_from, until: p.challenge_until, basis: { permit: { id: p.id, humanId: p.human_id, host: p.host_id, guest: p.guest_id,
      organizationId: p.organization_id, installationId: p.installation_id, repositoryId: p.repository_id,
      validFrom: p.valid_from, validUntil: p.valid_until, maxTtl: p.max_ttl, authorityReference: p.authority_reference },
      bindingId: p.binding_id, githubUserId: p.github_user_id, unlinkCount: p.unlink_count } } : null;
  }

  /** One statement orders permission/registration/unlink withdrawal and removal of
   * the UV's WebAuthn registration against claim, and requires the challenge issued
   * under this same basis. No match, no change.
   * It precedes the GitHub check, so a resent request cannot cause further probe IATs.
   * A confirmed claim is never released, even if that check fails or no provider result
   * is received, and counts toward the permit's limit in this same statement. */
  async claim(issuanceId: string, basis: DirectBasis, uvRegistrationId: string, request: { readonly id: string; readonly digest: string; readonly challenge: string },
    until: number, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO hyperv_direct_issuances
      (id, permit_id, request_id, request_digest, challenge, binding_id, github_user_id, unlink_count,
        uv_registration_id, valid_until, claimed_at, state)
      SELECT ?, l.id, ?, ?, c.challenge, l.binding_id, l.github_user_id, l.unlink_count, w.id, ?, ?, 'claimed'
      FROM ${this.view} l JOIN hyperv_direct_challenges c ON c.permit_id = l.id AND c.binding_id = l.binding_id
        AND c.github_user_id = l.github_user_id AND c.unlink_count = l.unlink_count
      JOIN webauthn_current_registrations w ON w.human_id = l.human_id
      WHERE w.id = ? AND c.challenge = ? AND c.issued_at <= ? AND c.expires_at >= ?
        AND l.id = ? AND l.binding_id = ? AND l.github_user_id = ? AND l.unlink_count = ?
        AND l.valid_from <= ? AND l.valid_until >= ? AND ? > ?
        AND NOT EXISTS (SELECT 1 FROM hyperv_direct_issuances i WHERE i.permit_id = l.id AND i.request_id = ?)
        AND (SELECT count(*) FROM hyperv_direct_issuances i WHERE i.permit_id = l.id) < l.max_issuances
      RETURNING id`)
      .bind(issuanceId, request.id, request.digest, until, now, uvRegistrationId, request.challenge, now, until, basis.permit.id,
        basis.bindingId, basis.githubUserId, basis.unlinkCount, now, until, until, now, request.id).all();
    return results.length === 1;
  }

  /** The claimed row's own permit, registrations, link and UV registration, read again. */
  private get liveBasis(): string {
    return `EXISTS (
        SELECT 1 FROM ${this.view} b JOIN webauthn_current_registrations w ON w.human_id = b.human_id
        WHERE w.id = hyperv_direct_issuances.uv_registration_id AND b.id = permit_id AND b.valid_from <= ? AND b.valid_until > ?
          AND b.binding_id = hyperv_direct_issuances.binding_id AND b.github_user_id = hyperv_direct_issuances.github_user_id
          AND b.unlink_count = hyperv_direct_issuances.unlink_count
      )`;
  }

  /** The last database check before GitHub is asked for the guest's IAT. Anything
   * withdrawn during the GitHub check is refused here. The caller must have seen the
   * probe IAT's revocation confirmed, which this records. Only after `true` may an IAT
   * exist for this row. */
  async request(id: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE hyperv_direct_issuances SET probe_revocation = 'confirmed', checked_at = ?
      WHERE id = ? AND state = 'claimed' AND probe_revocation IS NULL AND valid_until > ? AND ${this.liveBasis} RETURNING id`)
      .bind(now, id, now, now, now).all();
    return results.length === 1;
  }

  /** Ends a claim for which no IAT was requested for the guest. The attempt stays used. */
  async cancel(id: string, probe: ProbeRevocation, now: number): Promise<void> {
    await this.db.prepare(`UPDATE hyperv_direct_issuances SET state = 'cancelled', result_at = ?,
      probe_revocation = coalesce(probe_revocation, ?), checked_at = coalesce(checked_at, ?) WHERE id = ? AND state = 'claimed'`)
      .bind(now, probe, now, id).all();
  }

  async result(id: string, state: 'issued' | 'unknown' | 'failed', expiresAt: number | null, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE hyperv_direct_issuances SET state = ?, expires_at = ?, result_at = ?
      WHERE id = ? AND state = 'claimed' RETURNING id`).bind(state, expiresAt, now, id).all();
    return results.length === 1;
  }

  /** This is the final database authorization point, not proof of network receipt.
   * The UV registration comes from the claimed row, so no caller can substitute one. */
  async deliver(id: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE hyperv_direct_issuances SET state = 'delivered', delivered_at = ?
      WHERE id = ? AND state = 'issued' AND withheld_reason IS NULL AND revocation = 'not_requested'
        AND expires_at > ? AND valid_until > ? AND ${this.liveBasis} RETURNING id`).bind(now, id, now, now, now, now).all();
    return results.length === 1;
  }

  async withhold(id: string, reason: HypervDirectWithheldReason, now: number): Promise<void> {
    await this.db.prepare(`UPDATE hyperv_direct_issuances SET withheld_reason = ?, withheld_at = ? WHERE id = ? AND state = 'issued'`)
      .bind(reason, now, id).all();
  }

  /** The Broker's own revocation only, never what a guest reports. */
  async revocation(id: string, result: 'requested' | 'confirmed' | 'failed' | 'unknown', now: number): Promise<void> {
    await this.db.prepare(`UPDATE hyperv_direct_issuances SET revocation = ?, revocation_updated_at = ? WHERE id = ?`).bind(result, now, id).all();
  }
}

/** Internal #128 issuance trial only. A permit confirmed in the Console is never a
 * basis here: hyperv_direct_trial_live is supplied by tests, not by a migration. */
export class HypervDirectStore extends HypervDirectLedger {
  constructor(db: StoreDatabase, private readonly authority: HypervDirectAuthority) { super(db, 'hyperv_direct_trial_live'); }

  async challenge(candidate: unknown, clock: () => number) {
    const started = clock();
    if (!time(started)) return null;
    // Not cloned: the candidate may be a Request and is never read again here.
    const confirmed = structuredClone(await this.authority.challenge(candidate, started));
    return confirmed.status === 'verified' ? this.issueChallenge(confirmed.value, started, clock()) : null;
  }
}
