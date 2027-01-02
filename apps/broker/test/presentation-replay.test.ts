import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { expect, it } from 'vitest';
import { PresentationReplayStore, type VerifiedPresentation } from '../src/store/presentation-replay.js';
import { applyMigrationsInWorkerd, migrationWorker } from './support/migrations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

// Small domains make replays, shared nonces and equal boundaries frequent.
const name = fc.constantFrom('a', 'b');
const time = fc.integer({ min: 1, max: 8 });
const presentation = fc.record({ audience: name, presenterKeyThumbprint: name, nonce: name, expiresAt: time });
const key = (p: VerifiedPresentation) => JSON.stringify([p.audience, p.presenterKeyThumbprint, p.nonce]);

it('never accepts a request twice, whatever the clock of each cleanup', async () => {
  const db = migratedSqlite();
  try {
    const store = new PresentationReplayStore(sqliteAdapter(db));
    const step = fc.oneof({ weight: 3, arbitrary: presentation }, { weight: 1, arbitrary: time });
    let base = 0;
    await fc.assert(fc.asyncProperty(fc.array(step, { maxLength: 40 }), async steps => {
      // The floor never moves back, so each run starts later, with an empty table.
      base += 10;
      await store.prune(base);
      const accepted = new Set<string>();
      const keys = new Set<string>();
      let latestCleanup = base;
      for (const raw of steps) {
        if (typeof raw === 'number') {
          await store.prune(base + raw);
          latestCleanup = Math.max(latestCleanup, base + raw);
          continue;
        }
        const s = { ...raw, expiresAt: base + raw.expiresAt };
        const signed = JSON.stringify([key(s), s.expiresAt]);
        const result = await store.consume(s);
        if (result) expect(accepted).not.toContain(signed);
        // A new request is not mistaken for a replay of another audience, key or nonce.
        if (!keys.has(key(s)) && s.expiresAt > latestCleanup) expect(result).toBe(true);
        if (result) { accepted.add(signed); keys.add(key(s)); }
      }
      await store.prune(latestCleanup);
      expect(db.prepare('SELECT count(*) AS n FROM presentation_replays WHERE expires_at <= ?').get(latestCleanup)).toEqual({ n: 0 });
    }), { numRuns: 500 });
  } finally { db.close(); }
});

function runtime(persistence: string): Miniflare {
  return new Miniflare({
    workers: [{ config: { name: 'presentation-replay', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'migrations.js', modules: { 'migrations.js': { type: 'esm', contents: migrationWorker() } } },
      env: { DB: { type: 'd1', id: 'isolated-presentation-replay' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0, resourcePersistencePath: persistence,
  });
}
async function verifier(mf: Miniflare): Promise<PresentationReplayStore> {
  return new PresentationReplayStore(await mf.getD1Database('DB') as unknown as D1Database);
}

it('accepts one of many concurrent copies in D1, and none after a restart or an early cleanup', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mitomein-presentation-replay-'));
  let mf = runtime(directory);
  try {
    await applyMigrationsInWorkerd(mf);
    const verifiers = await Promise.all([verifier(mf), verifier(mf), verifier(mf)]);
    const now = Math.floor(Date.now() / 1000);
    let run = 0;
    await fc.assert(fc.asyncProperty(fc.array(fc.nat(3), { minLength: 2, maxLength: 12 }), async copies => {
      run++;
      const results = await Promise.all(copies.map(async (n, i) => ({ n, accepted: await verifiers[i % 3]!.consume({
        audience: 'verifier', presenterKeyThumbprint: 'key', nonce: `${run}-${n}`, expiresAt: now + 600 }) })));
      expect(results.filter(r => r.accepted).map(r => r.n).sort()).toEqual([...new Set(copies)].sort());
    }), { numRuns: 20 });

    const old = { audience: 'verifier', presenterKeyThumbprint: 'key', nonce: 'old', expiresAt: now - 10 };
    const live = { ...old, nonce: 'live', expiresAt: now + 600 };
    expect(await verifiers[0]!.consume(old)).toBe(true);
    expect(await verifiers[0]!.consume(live)).toBe(true);
    await mf.dispose();
    mf = runtime(directory);
    const restarted = await verifier(mf);
    expect(await restarted.consume(old)).toBe(false);
    // A cleanup clock a day ahead is held to D1's clock, so live requests still work.
    await restarted.prune(now + 86_400);
    const db = await mf.getD1Database('DB');
    expect((await db.prepare("SELECT nonce FROM presentation_replays WHERE nonce IN ('old', 'live')").all()).results).toEqual([{ nonce: 'live' }]);
    await expect(db.prepare("DELETE FROM presentation_replays WHERE nonce = 'live'").run()).rejects.toThrow('still acceptable');
    await expect(db.prepare('UPDATE presentation_replay_floor SET expired_through = 0').run()).rejects.toThrow('moved backwards');
    expect(await restarted.consume(old)).toBe(false);
    expect(await restarted.consume(live)).toBe(false);
    expect(await restarted.consume({ ...live, nonce: 'new' })).toBe(true);
  } finally { await mf.dispose(); await rm(directory, { recursive: true, force: true }); }
}, 30_000);
