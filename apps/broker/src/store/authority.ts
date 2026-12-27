import type { StoreDatabase } from './index.js';

/** Sole-owner admission remains independent of delegation policy contents. */
export class AuthorityStore {
  constructor(private readonly db: StoreDatabase) {}
  async isSoleHuman(humanId: string): Promise<boolean> {
    const { results } = await this.db.prepare(`SELECT id FROM humans WHERE id = ? AND (SELECT count(*) FROM humans) = 1`)
      .bind(humanId).all<{ id: string }>();
    return results.length === 1;
  }
}
