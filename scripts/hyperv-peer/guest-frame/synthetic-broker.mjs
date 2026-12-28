import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// Helper of check.py only. One JSON command per stdin line, one JSON reply per line.
// It plays two test roles: a throwaway host key that never leaves this process, and
// the real Broker matcher over a registry that holds only that key's public half.
const root = fileURLToPath(new URL('../../../', import.meta.url));
const matcher = 'apps/broker/src/domain/hyperv-guest-observation.ts';
// #148 is not merged into this base. Use its exact blob until the file exists here.
const reviewed = '17aeb05ecb0fa4b2dbe523477d8aa53fddeaf5e1';
const local = existsSync(join(root, matcher));
const matcherSource = local ? undefined : execFileSync('git', ['show', `${reviewed}:${matcher}`], { cwd: root, encoding: 'utf8' });
const server = await createServer({
  root, configFile: false, logLevel: 'error', appType: 'custom', optimizeDeps: { noDiscovery: true },
  server: { middlewareMode: true, ws: false, hmr: false, watch: null },
  plugins: local ? [] : [{
    name: 'reviewed-matcher', enforce: 'pre',
    resolveId: id => id === `/${matcher}` ? join(root, matcher) : undefined,
    load: id => id === join(root, matcher) ? matcherSource : undefined,
  }],
});
let db;
try {
  const { matchGuestRegistrationObservation } = await server.ssrLoadModule(`/${matcher}`);
  const { HypervRegistry } = await server.ssrLoadModule('/apps/broker/src/store/hyperv-registry.ts');
  const { migratedSqlite, sqliteAdapter } = await server.ssrLoadModule('/apps/broker/test/support/sqlite.ts');
  db = migratedSqlite();
  const unavailable = async () => ({ status: 'unavailable', reason: 'No enrollment authority' });
  const registry = new HypervRegistry(sqliteAdapter(db), { verifyHost: unavailable, verifyGuest: unavailable, verifyRemoval: unavailable });
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const bytes = text => new Uint8Array(Buffer.from(text, 'base64url'));

  const commands = {
    async register({ humanId, host }) {
      const point = Buffer.from(await crypto.subtle.exportKey('raw', publicKey)).toString('base64url');
      db.prepare('INSERT INTO humans VALUES (?,?,?)').run(humanId, 'https://op.invalid', 'subject');
      db.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').run(host, humanId, point, 1);
      return { matcher: local ? 'working tree' : reviewed.slice(0, 7) };
    },
    async sign({ payload }) {
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, bytes(payload));
      return { signature: Buffer.from(signature).toString('base64url') };
    },
    async match({ pop, observation, target }) {
      const match = await matchGuestRegistrationObservation({
        pop, target, observation: { payload: bytes(observation.payload), signature: bytes(observation.signature) },
      }, { registry, now: () => Math.floor(Date.now() / 1000) });
      for (const table of ['hyperv_guests', 'hyperv_registration_actions', 'grants', 'issuances'])
        assert.equal(db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n, 0);
      return { match: match ?? null };
    },
  };
  for await (const line of createInterface({ input: process.stdin })) {
    const { command, ...input } = JSON.parse(line);
    console.log(JSON.stringify(await commands[command](input)));
  }
} finally {
  db?.close();
  await server.close();
}
