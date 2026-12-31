import type { StoreDatabase } from './index.js';

/** Bound each invocation's writes; later scheduled runs drain any remaining backlog. */
export const MAINTENANCE_BATCH_SIZE = 100;

/** now is trusted Unix time in seconds, never a caller-supplied request timestamp. */
export async function maintainStore(db: StoreDatabase, now: number): Promise<void> {
  if (!Number.isSafeInteger(now) || now < 0) throw new Error('Invalid maintenance time');

  await db.prepare(`DELETE FROM used_nonces WHERE (session_id, nonce) IN (
    SELECT session_id, nonce FROM used_nonces WHERE retain_until < ?
    ORDER BY retain_until, session_id, nonce LIMIT ?
  )`).bind(now, MAINTENANCE_BATCH_SIZE).all();

  await db.prepare(`DELETE FROM github_link_attempts WHERE state_hash IN (
    SELECT state_hash FROM github_link_attempts WHERE expires_at <= ?
    ORDER BY expires_at, state_hash LIMIT ?
  )`).bind(now, MAINTENANCE_BATCH_SIZE).all();

  // Successful decisions remain the authority/audit basis of binding and unbinding.
  await db.prepare(`DELETE FROM github_binding_attempts WHERE id IN (
    SELECT id FROM github_binding_attempts WHERE expires_at <= ? AND (outcome IS NULL OR outcome NOT IN ('bound', 'unbound'))
    ORDER BY expires_at, id LIMIT ?
  )`).bind(now, MAINTENANCE_BATCH_SIZE).all();

  // Match BrokerStore.expire: Deny, Permit, failed and undecided rows are not expiry.
  // The conditional update and its audit triggers commit together, even on overlapping runs.
  await db.prepare(`UPDATE permission_requests SET state = 'expired', resolved_at = ?
    WHERE id IN (
      SELECT r.id FROM permission_requests r
      WHERE r.state = 'pending' AND r.approval_expires_at <= ?
        AND EXISTS (SELECT 1 FROM decisions d WHERE d.request_id = r.id
          AND d.status = 'evaluated' AND d.outcome = 'require_approval')
      ORDER BY r.approval_expires_at, r.id LIMIT ?
    ) AND state = 'pending'`).bind(now, now, MAINTENANCE_BATCH_SIZE).all();

  // An abandoned registration keeps its key, nonce and PKCE verifier no longer than this.
  await db.prepare(`DELETE FROM webauthn_registration_attempts WHERE id IN (
    SELECT id FROM webauthn_registration_attempts WHERE expires_at <= ? ORDER BY expires_at, id LIMIT ?
  )`).bind(now, MAINTENANCE_BATCH_SIZE).all();

  // Expired rows are refused before they are removed. Audit events keep the history.
  for (const [table, deadline] of [['hyperv_uv_attempts', 'expires_at'], ['hyperv_user_verifications', 'valid_until']] as const) {
    await db.prepare(`DELETE FROM ${table} WHERE id IN (
      SELECT id FROM ${table} WHERE ${deadline} <= ? ORDER BY ${deadline}, id LIMIT ?
    )`).bind(now, MAINTENANCE_BATCH_SIZE).all();
  }
}
