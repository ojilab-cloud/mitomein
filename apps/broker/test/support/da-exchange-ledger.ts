import { DatabaseSync } from 'node:sqlite';
import type { DaExchangeLedger } from '../../src/domain/da-exchange.js';

/** Test-only persistent adapter. No product migration or production database. */
export class SqliteExchangeLedger implements DaExchangeLedger {
  readonly db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`CREATE TABLE IF NOT EXISTS exchange_nonces (
      nonce TEXT PRIMARY KEY, audience TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS exchange_claims (
      issuer TEXT NOT NULL, delegation_id TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE, claimed_at INTEGER NOT NULL,
      PRIMARY KEY (issuer, delegation_id)
    );`);
  }
  async create(nonce: string, audience: string, issuedAt: number, expiresAt: number): Promise<void> {
    this.db.prepare('INSERT INTO exchange_nonces VALUES (?, ?, ?, ?)').run(nonce, audience, issuedAt, expiresAt);
  }
  async claim(input: Parameters<DaExchangeLedger['claim']>[0]): Promise<boolean> {
    const { nonce, audience, issuer, delegationId, now } = input;
    // One statement owns both uniqueness constraints: no check-then-write gap.
    const result = this.db.prepare(`INSERT INTO exchange_claims
      SELECT ?, ?, nonce, ? FROM exchange_nonces
      WHERE nonce = ? AND audience = ? AND issued_at <= ? AND ? < expires_at
      ON CONFLICT DO NOTHING`).run(issuer, delegationId, now, nonce, audience, now, now);
    return result.changes === 1;
  }
  close(): void { this.db.close(); }
}
