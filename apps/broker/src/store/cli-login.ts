import type { StoreDatabase } from './index.js';

export interface CliLogin {
  id: string; keyThumbprint: string; publicKey: string; label: string;
  initiatorIp: string | null; initiatorCountry: string | null; createdAt: number; expiresAt: number;
  confirmationHash: string; failedAttempts: number; lockedAt: number | null; deniedAt: number | null;
  approvedAt: number | null; consumedAt: number | null; lastPolledAt: number | null;
  humanId: string | null;
  approvedCliLifetimeSeconds: number | null; approvedWorkloadLifetimeSeconds: number | null;
}
// Operational limits bound guessing and polling within each short-lived procedure.
export const MAX_CONFIRMATION_ATTEMPTS = 5;
export const POLL_INTERVAL_SECONDS = 5;
const pending = 'approved_at IS NULL AND denied_at IS NULL AND locked_at IS NULL AND consumed_at IS NULL';
const registeredHuman = `(SELECT count(*) FROM humans) = 1
  AND EXISTS (SELECT 1 FROM humans WHERE id = cli_logins.human_id)`;

/** Stores device pairing without granting delegation authority. */
export class CliLoginStore {
  constructor(private readonly db: StoreDatabase) {}

  async begin(login: Pick<CliLogin, 'id' | 'keyThumbprint' | 'publicKey' | 'label' | 'initiatorIp' | 'initiatorCountry' | 'createdAt' | 'expiresAt' | 'confirmationHash'>): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO cli_logins
      (id, key_thumbprint, public_key, label, initiator_ip, initiator_country, created_at, expires_at, confirmation_hash)
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM workload_sessions WHERE key_thumbprint = ?)
      ON CONFLICT (id) DO NOTHING RETURNING id`)
      .bind(login.id, login.keyThumbprint, login.publicKey, login.label, login.initiatorIp, login.initiatorCountry,
        login.createdAt, login.expiresAt, login.confirmationHash, login.keyThumbprint).all();
    return results.length === 1;
  }

  async find(id: string): Promise<CliLogin | undefined> {
    const { results } = await this.db.prepare(`SELECT id, key_thumbprint AS keyThumbprint, public_key AS publicKey,
      label, initiator_ip AS initiatorIp, initiator_country AS initiatorCountry, created_at AS createdAt,
      expires_at AS expiresAt, confirmation_hash AS confirmationHash, failed_attempts AS failedAttempts,
      locked_at AS lockedAt, denied_at AS deniedAt, approved_at AS approvedAt, consumed_at AS consumedAt,
      last_polled_at AS lastPolledAt, human_id AS humanId,
      approved_cli_lifetime_seconds AS approvedCliLifetimeSeconds,
      approved_workload_lifetime_seconds AS approvedWorkloadLifetimeSeconds
      FROM cli_logins WHERE id = ? AND public_key IS NOT NULL`)
      .bind(id).all<CliLogin>();
    return results[0];
  }

  async approve(id: string, hash: string, human: string, session: string, now: number,
    cliLifetimeSeconds: number, workloadLifetimeSeconds: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET human_id = ?, approver_session_id = ?, approved_at = ?,
      approved_cli_lifetime_seconds = ?, approved_workload_lifetime_seconds = ?
      WHERE id = ? AND confirmation_hash = ? AND failed_attempts < ? AND ${pending} AND expires_at > ?
      AND (SELECT count(*) FROM humans) = 1
      AND EXISTS (SELECT 1 FROM humans WHERE id = ?)
      AND EXISTS (SELECT 1 FROM human_sessions s WHERE s.id = ? AND s.human_id = ? AND s.kind = 'console'
        AND s.revoked_at IS NULL AND s.expires_at > ?) RETURNING id`)
      .bind(human, session, now, cliLifetimeSeconds, workloadLifetimeSeconds,
        id, hash, MAX_CONFIRMATION_ATTEMPTS, now, human, session, human, now).all();
    return results.length === 1;
  }

  async wrongCode(id: string, hash: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET failed_attempts = failed_attempts + 1,
      locked_at = CASE WHEN failed_attempts + 1 >= ? THEN ? ELSE NULL END
      WHERE id = ? AND confirmation_hash != ? AND ${pending} AND expires_at > ? RETURNING id`)
      .bind(MAX_CONFIRMATION_ATTEMPTS, now, id, hash, now).all();
    return results.length === 1;
  }

  async deny(id: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET denied_at = ?
      WHERE id = ? AND ${pending} AND expires_at > ? RETURNING id`).bind(now, id, now).all();
    return results.length === 1;
  }

  async poll(id: string, key: string, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET last_polled_at = ? WHERE id = ?
      AND key_thumbprint = ? AND expires_at > ? AND denied_at IS NULL AND locked_at IS NULL AND consumed_at IS NULL
      AND (last_polled_at IS NULL OR last_polled_at + ? <= ?) RETURNING id`)
      .bind(now, id, key, now, POLL_INTERVAL_SECONDS, now).all();
    return results.length === 1;
  }

  /** Both sessions and their audit record are inserted by the same statement's trigger. */
  async redeem(id: string, key: string, humanSessionId: string, workloadSessionId: string,
    sessionExpiresAt: number, workloadExpiresAt: number, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`UPDATE cli_logins SET consumed_at = ?, human_session_id = ?,
      workload_session_id = ?, session_expires_at = ?, workload_expires_at = ?
      WHERE id = ? AND key_thumbprint = ? AND approved_at IS NOT NULL AND denied_at IS NULL AND locked_at IS NULL
      AND expires_at > ? AND consumed_at IS NULL AND ${registeredHuman}
      AND NOT EXISTS (SELECT 1 FROM workload_sessions WHERE key_thumbprint = ?) RETURNING id`)
      .bind(now, humanSessionId, workloadSessionId, sessionExpiresAt, workloadExpiresAt, id, key, now, key).all();
    return results.length === 1;
  }
}
