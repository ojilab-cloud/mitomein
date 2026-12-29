#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { addAbortSignal } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Guest side of one attended trial. Sends one registration PoP and checks the one answer.
// Nothing is registered or kept, and output is limited to the fixed words in this file.
const root = fileURLToPath(new URL('../../../', import.meta.url));
const cli = join(root, 'target/debug/mitomein');
export const guestScript = join(root, 'scripts/hyperv-peer/guest-frame/guest_registration.py');
export const TRIAL = Object.freeze({ port: 50101, origin: 'https://broker.invalid', host: 'trial-host-v1', workload: 'trial-workload-v1' });
const WINDOW = 240, EXCHANGE_SECONDS = 60, INPUT_SECONDS = 30, MAX_INPUT = 1024;
const human = 'trial-human';

/** Carries only the stage that refused, never a value, path or child output. */
export class Refused extends Error {
  constructor(stage) { super(stage); this.stage = stage; }
}
function require(condition, stage) { if (!condition) throw new Refused(stage); }
const unixNow = () => Math.floor(Date.now() / 1000);

export function parseArguments(args) {
  if (args.length === 1 && args[0] === '--offline-only') return { mode: 'offline' };
  require(args.length === 2 && args[0] === '--send-once'
    && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(args[1])
    && args[1] !== '00000000-0000-0000-0000-000000000000', 'Arguments');
  return { mode: 'send', vm: args[1] };
}

function decode(value, length) {
  if (typeof value !== 'string') return undefined;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === length && bytes.toString('base64url') === value ? bytes : undefined;
}

/** One compact JSON line. Comparing the re-encoded text also refuses duplicate keys and escapes. */
export async function parseInput(bytes, now) {
  const line = bytes.toString('latin1').replace(/\r?\n$/, '');
  let value;
  try { value = JSON.parse(line); } catch { throw new Refused('Input'); }
  require(value !== null && typeof value === 'object' && JSON.stringify(value) === line
    && Object.keys(value).sort().join() === 'challenge,expiresAt,issuedAt,publicPoint', 'Input');
  const { challenge, issuedAt, expiresAt } = value, publicPoint = decode(value.publicPoint, 65);
  require(decode(challenge, 32) && publicPoint?.[0] === 4 && Number.isSafeInteger(issuedAt) && issuedAt >= 0
    && Number.isSafeInteger(expiresAt) && expiresAt - issuedAt === WINDOW, 'Input');
  // Refuses a point that is not on the curve.
  try { await crypto.subtle.importKey('raw', publicPoint, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']); }
  catch { throw new Refused('Input'); }
  require(issuedAt <= now && now < expiresAt, 'Clock');
  return { challenge, issuedAt, expiresAt, publicPoint };
}

async function readInput(stream, signal) {
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of addAbortSignal(AbortSignal.any([signal, AbortSignal.timeout(INPUT_SECONDS * 1000)]), stream)) {
      size += chunk.length;
      require(size <= MAX_INPUT, 'Input');
      chunks.push(chunk);
    }
  } catch { throw new Refused('Input'); }
  return Buffer.concat(chunks);
}

/** Settles only after the child has ended, so cleanup cannot race with it. */
function run(command, args, { input, seconds, signal, env, onPeer }) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, env, signal, timeout: seconds * 1000, killSignal: 'SIGKILL',
      stdio: onPeer ? ['pipe', 'pipe', 'pipe', 'pipe'] : ['pipe', 'pipe', 'pipe'] });
    const output = ['', ''];
    [child.stdout, child.stderr].forEach((stream, index) => stream?.setEncoding('utf8').on('data', (text) => {
      output[index] += text;
      if (output[index].length > 65536) child.kill('SIGKILL');
    }));
    child.on('error', (error) => { if (child.pid === undefined) reject(error); });
    child.on('close', (status) => resolve({ status, stdout: output[0], stderr: output[1] }));
    child.stdin?.on('error', () => {});
    child.stdin?.end(input);
    if (onPeer && child.stdio[3]) onPeer(child.stdio[3]);
  });
}

async function guestKey(action, store, signal, input = '') {
  const result = await run(cli, ['guest-key', action, '--store-dir', store],
    { input, seconds: 10, signal, env: { HOME: join(store, '../unused-home') } });
  assert.equal(result.status, 0);
  return result.stdout;
}

// The fixed messages of guest_registration.py. Any other text is not repeated.
const transportStages = new Map([
  ['the host closed without a complete response; it gives no reason', 'Transport-Closed'],
  ['the host response is malformed', 'Transport-Malformed'],
  ['the total deadline expired', 'Transport-Deadline'],
  ['the connection to the host failed', 'Transport-Connection'],
  ['local input or socket setup failed', 'Transport-Local'],
]);

/** The real, unmodified guest script. The only transport used by --send-once. */
export const sendOnce = { command: ['-I', '-B', guestScript] };

async function exchange(pop, seconds, transport, signal) {
  const result = await run('python3', [...transport.command, '--port', String(TRIAL.port), '--timeout', String(seconds)],
    { input: pop, seconds: seconds + 5, signal, env: { PATH: process.env.PATH, LC_ALL: 'C.UTF-8' }, onPeer: transport.onPeer });
  const reason = /^NOT OBSERVED: ([^\n]*)\n$/.exec(result.stderr)?.[1];
  require(result.status === 0, transportStages.get(reason) ?? 'Transport-Other');
  const { payload, signature } = JSON.parse(result.stdout).unverifiedObservation;
  return { payload: new Uint8Array(Buffer.from(payload, 'base64url')), signature: new Uint8Array(Buffer.from(signature, 'base64url')) };
}

/** The real Broker matcher over a fresh in-memory SQLite database for each use. */
export async function loadBroker() {
  const matcher = 'apps/broker/src/domain/hyperv-guest-observation.ts';
  // #148 is not merged into this base. Use its exact blob until the file exists here.
  const reviewed = '17aeb05ecb0fa4b2dbe523477d8aa53fddeaf5e1';
  const path = join(root, matcher);
  const source = existsSync(path) ? undefined
    : execFileSync('git', ['show', `${reviewed}:${matcher}`], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const { createServer } = await import('vite');
  const server = await createServer({
    root, configFile: false, logLevel: 'silent', appType: 'custom', optimizeDeps: { noDiscovery: true },
    server: { middlewareMode: true, ws: false, hmr: false, watch: null },
    plugins: source === undefined ? [] : [{
      name: 'reviewed-matcher', enforce: 'pre',
      resolveId: (id) => id === `/${matcher}` ? path : undefined,
      load: (id) => id === path ? source : undefined,
    }],
  });
  try {
    const { matchGuestRegistrationObservation } = await server.ssrLoadModule(`/${matcher}`);
    const { HypervRegistry } = await server.ssrLoadModule('/apps/broker/src/store/hyperv-registry.ts');
    const { migratedSqlite, sqliteAdapter } = await server.ssrLoadModule('/apps/broker/test/support/sqlite.ts');
    const unavailable = async () => ({ status: 'unavailable', reason: 'No enrollment authority' });
    return {
      close: () => server.close(),
      async match(publicPoint, input) {
        const db = migratedSqlite();
        try {
          // A synthetic parent row for the matcher, not a registration.
          db.prepare('INSERT INTO humans VALUES (?,?,?)').run(human, 'https://op.invalid', 'subject');
          db.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').run(TRIAL.host, human, publicPoint.toString('base64url'), 1);
          const registry = new HypervRegistry(sqliteAdapter(db), { verifyHost: unavailable, verifyGuest: unavailable, verifyRemoval: unavailable });
          const match = await matchGuestRegistrationObservation(input, { registry, now: unixNow });
          for (const table of ['hyperv_guests', 'hyperv_registration_actions', 'grants', 'issuances'])
            assert.equal(db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n, 0);
          return match;
        } finally { db.close(); }
      },
    };
  } catch (error) { await server.close(); throw error; }
}

/** One attempt with its own throwaway key. progress.sent turns true before any connection can start. */
export async function runTrial({ broker, vm, input, transport, signal, progress, temporaryRoot = '/dev/shm' }) {
  let stage = 'Preparation', directory;
  try {
    const { publicPoint, ...window } = await parseInput(input, unixNow());
    // Memory-backed, so the throwaway seed does not reach a disk file.
    directory = mkdtempSync(join(temporaryRoot, 'mitomein-frame-trial-'));
    const store = join(directory, 'store');
    mkdirSync(store, { mode: 0o700 });
    stage = 'Key';
    const { thumbprint } = JSON.parse(await guestKey('init', store, signal));
    stage = 'Possession';
    const claim = { brokerOrigin: TRIAL.origin, ...window, host: TRIAL.host, vm, workload: TRIAL.workload };
    const pop = await guestKey('registration-pop', store, signal, JSON.stringify(claim));
    const seconds = Math.min(EXCHANGE_SECONDS, window.expiresAt - unixNow());
    require(seconds >= 1, 'Clock');
    require(!signal.aborted, 'Interrupted');
    stage = 'Transport-Other';
    progress.sent = true;
    const observation = await exchange(pop, seconds, transport, signal);
    stage = 'Match';
    // The expected target comes from this side's own inputs, never from the answer.
    const match = await broker.match(publicPoint, { pop: JSON.parse(pop), observation,
      target: { ...claim, humanId: human, uid: process.getuid(), thumbprint } });
    require(match, 'Match');
    return match;
  } catch (error) {
    if (signal.aborted) throw new Refused('Interrupted');
    throw error instanceof Refused ? error : new Refused(stage);
  } finally {
    if (directory) {
      try { rmSync(directory, { recursive: true, force: true }); } catch { throw new Refused('Cleanup'); }
    }
  }
}

async function main() {
  const progress = { sent: false }, interruption = new AbortController();
  for (const name of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(name, () => interruption.abort());
  process.stdout.on('error', () => {}); // A lost SSH session must not skip the cleanup.
  const { signal } = interruption;
  let broker, result;
  try {
    const { mode, vm } = parseArguments(process.argv.slice(2));
    try {
      accessSync(cli, constants.X_OK);
      broker = await loadBroker();
    } catch { throw new Refused('Preparation'); }
    if (mode === 'offline') {
      const { checkOffline } = await import('./offline-checks.mjs');
      try { result = `offline-checks-passed cases=${await checkOffline(broker)}`; }
      catch { throw new Refused('Offline'); }
    } else {
      const input = await readInput(process.stdin, signal);
      await runTrial({ broker, vm, input, transport: sendOnce, signal, progress });
      result = 'matched';
    }
  } catch (error) {
    process.exitCode = 1;
    const stage = error instanceof Refused ? error.stage : 'Unexpected';
    result = `refused:${signal.aborted ? 'Interrupted' : stage}`;
  } finally { await broker?.close().catch(() => {}); }
  console.log(`guestTrial=${result} connection=${progress.sent ? 'attempted' : 'none'}`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) main(); // Not awaited: offline-checks.mjs imports this module.
