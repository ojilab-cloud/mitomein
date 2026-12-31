import { HypervDirectLedger, time, type HypervDirectChallengeRequest, type SignedNonce } from './hyperv-direct.js';
import type { StoreDatabase } from './index.js';

export type HypervRevocationClaimOutcome = 'recorded' | 'conflict' | 'replayed' | 'missing';

/** The product ledger. Its only basis is a permit whose Human agreed to issuing IATs
 * (0018); trial permits and v1 confirmations are not in that view. Not connected yet. */
export class HypervGuestLedger extends HypervDirectLedger {
  constructor(db: StoreDatabase, private readonly now: () => number) { super(db, 'hyperv_direct_issuable'); }

  /** `verifiedAt` is when the caller verified the signature; the clock is read again. */
  challenge(request: HypervDirectChallengeRequest, verifiedAt: number) {
    return this.issueChallenge(request, verifiedAt, this.now());
  }

  /** Records what the recipient says about its own revocation. One statement consumes
   * the nonce and, through its trigger, records the first claim. Only `recorded`
   * changes anything. Throws when the outcome is unknown. */
  async claimRevocation(claim: SignedNonce & { readonly guest: string; readonly issuanceId: string;
    readonly result: 'confirmed' | 'failed' | 'unknown' }, verifiedAt: number): Promise<HypervRevocationClaimOutcome> {
    const { guest, issuanceId, result, nonceHash, signatureUntil, nonceUntil } = claim, now = this.now();
    if (![now, verifiedAt, signatureUntil, nonceUntil].every(time) || nonceUntil < signatureUntil) throw new Error('Invalid claim time');
    if (now < verifiedAt || now >= signatureUntil) return 'replayed';
    const { results } = await this.db.prepare(`INSERT INTO hyperv_direct_revocation_nonces
      (guest_id, nonce_hash, issuance_id, result, accepted_at, accept_until)
      SELECT r.guest_id, ?, r.issuance_id, ?, ?, ? FROM hyperv_direct_reportable r WHERE r.issuance_id = ? AND r.guest_id = ?
        AND NOT EXISTS (SELECT 1 FROM hyperv_direct_revocation_clocks k WHERE k.guest_id = r.guest_id AND k.accepted_at > ?)
        AND NOT EXISTS (SELECT 1 FROM hyperv_direct_revocation_nonces n WHERE n.guest_id = r.guest_id AND n.nonce_hash = ?)
        AND NOT EXISTS (SELECT 1 FROM hyperv_direct_revocation_claims c WHERE c.issuance_id = r.issuance_id AND c.result != ?)
      RETURNING issuance_id`).bind(nonceHash, result, now, nonceUntil, issuanceId, guest, now, nonceHash, result).all();
    if (results.length === 1) return 'recorded';
    // Only names the refusal: nothing was recorded, whatever this later read finds.
    const refusal = (await this.db.prepare(`SELECT
      EXISTS (SELECT 1 FROM hyperv_direct_revocation_nonces WHERE guest_id = ? AND nonce_hash = ?)
        OR EXISTS (SELECT 1 FROM hyperv_direct_revocation_clocks WHERE guest_id = ? AND accepted_at > ?) AS replayed,
      EXISTS (SELECT 1 FROM hyperv_direct_reportable WHERE issuance_id = ? AND guest_id = ?) AS reportable,
      EXISTS (SELECT 1 FROM hyperv_direct_revocation_claims WHERE issuance_id = ? AND result != ?) AS conflict`)
      .bind(guest, nonceHash, guest, now, issuanceId, guest, issuanceId, result)
      .all<{ replayed: number; reportable: number; conflict: number }>()).results[0];
    if (refusal?.replayed) return 'replayed';
    if (refusal && !refusal.reportable) return 'missing';
    if (refusal?.conflict) return 'conflict';
    throw new Error('Claim outcome unknown');
  }
}
