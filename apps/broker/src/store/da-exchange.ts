import type { DaExchangeLedger } from '../domain/da-exchange.js';

/** Internal D1 ledger. A verifier audience must share one durable database.
 * Never delete claims or restore an older ledger while assertions remain live. */
export class DaD1ExchangeLedger implements DaExchangeLedger {
  constructor(private readonly db: Pick<D1Database, 'prepare'>) {}

  async create(nonce: string, audience: string, issuedAt: number, expiresAt: number): Promise<void> {
    await this.db.prepare('INSERT INTO da_exchange_nonces VALUES (?, ?, ?, ?)')
      .bind(nonce, audience, issuedAt, expiresAt).run();
  }

  async claim(input: Parameters<DaExchangeLedger['claim']>[0]): Promise<boolean> {
    const { nonce, audience, issuer, delegationId, now } = input;
    // One INSERT owns both uniqueness constraints; nonce is never consumed by
    // a separate write that could succeed without the delegation claim.
    const result = await this.db.prepare(`INSERT INTO da_exchange_claims
      SELECT ?, ?, nonce, ? FROM da_exchange_nonces
      WHERE nonce = ? AND audience = ? AND issued_at <= ? AND ? < expires_at
      ON CONFLICT DO NOTHING`).bind(issuer, delegationId, now, nonce, audience, now, now).run();
    return result.meta.changes === 1;
  }
}
