import { createHash, randomBytes } from 'node:crypto';

/** Rows of migration 0017 for issuance tests, which need only a registration's identity.
 * They skip the product's registration flow; its own test covers that. */
export function uvRegistrations(db: Pick<D1Database, 'prepare'>, sessionId: string) {
  const sha256 = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
  return {
    async register(at: number) {
      const id = crypto.randomUUID(), credentialId = randomBytes(32).toString('base64url');
      const key = Buffer.concat([Buffer.of(4), randomBytes(64)]), publicKey = key.toString('base64url');
      await db.prepare(`INSERT INTO webauthn_registrations (id, human_id, credential_hash, public_key_hash,
        credential_id, public_key, created_at, created_session_id) VALUES (?, 'owner', ?, ?, ?, ?, ?, ?)`)
        .bind(id, sha256(credentialId), sha256(key), credentialId, publicKey, at, sessionId).run();
      return { id, publicKey };
    },
    async remove(id: string, at: number) {
      await db.prepare(`UPDATE webauthn_registrations SET revoked_at = ?, revoked_session_id = ?,
        credential_id = NULL, public_key = NULL WHERE id = ?`).bind(at, sessionId, id).run();
    },
  };
}
