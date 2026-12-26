import type { StoreDatabase } from "./index.js";

export interface SigningSession {
  workloadSessionId: string;
  humanSessionId: string;
  humanId: string;
  publicKey: string;
  keyThumbprint: string;
  signatureAlgorithm: string;
  sessionExpiresAt: number;
}

/** Resolve only a live CLI session; key identifiers are not session IDs. */
export async function findSigningSession(db: StoreDatabase, keyId: string, now: number): Promise<SigningSession | undefined> {
  const { results } = await db.prepare(`SELECT w.id AS workloadSessionId,
    h.id AS humanSessionId, h.human_id AS humanId, w.public_key AS publicKey,
    w.key_thumbprint AS keyThumbprint, w.signature_algorithm AS signatureAlgorithm,
    MIN(w.expires_at, h.expires_at) AS sessionExpiresAt
    FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
    WHERE w.key_thumbprint = ? AND h.kind = 'cli'
      AND (SELECT count(*) FROM humans) = 1
      AND EXISTS (SELECT 1 FROM humans WHERE id = h.human_id)
      AND w.revoked_at IS NULL AND h.revoked_at IS NULL
      AND w.expires_at > ? AND h.expires_at > ?`).bind(keyId, now, now).all<SigningSession>();
  return results.length === 1 ? results[0] : undefined;
}
