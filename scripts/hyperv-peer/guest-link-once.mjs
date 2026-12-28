#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

let transportAttempted = false;
async function main() {
  const { values } = parseArgs({ options: {
    fingerprint: { type: 'string' }, vm: { type: 'string' }, port: { type: 'string' },
    'send-once': { type: 'boolean' }, 'offline-only': { type: 'boolean' }, help: { type: 'boolean' },
  } });
  if (values.help) {
    console.log('Node 24, prebuilt target/debug/mitomein: --vm <full UUID> --port 50099 with either --offline-only or --send-once --fingerprint <independent lowercase SHA-256>. Sending requires separate operator approval. No retry.');
    return;
  }
  const offline = values['offline-only'] === true;
  if (process.platform !== 'linux' || process.versions.node.split('.')[0] !== '24'
    || process.getuid() !== process.geteuid() || values.port !== '50099'
    || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(values.vm ?? '')
    || values.vm.toLowerCase() === '00000000-0000-0000-0000-000000000000'
    || (offline ? values['send-once'] === true : values['send-once'] !== true)
    || (!offline && !/^[0-9a-f]{64}$/.test(values.fingerprint ?? '')))
    throw new Error('Trial prerequisites not met');

  const root = fileURLToPath(new URL('../../', import.meta.url));
  // Bundle the real Broker dependencies; Node's TS stripping cannot resolve their .js specifiers.
  const { build } = await import('vite');
  const built = await build({ configFile: false, logLevel: 'silent',
    build: { write: false, minify: false, lib: {
      entry: fileURLToPath(new URL('./guest-link.mjs', import.meta.url)), formats: ['es'],
    } },
  });
  const bundles = Array.isArray(built) ? built : [built];
  const chunks = bundles.length === 1 && bundles[0].output.filter(item => item.type === 'chunk');
  if (!chunks || chunks.length !== 1) throw new Error('Trial verifier unavailable');
  const { prepareGuestLink, verifyGuestLink } = await import(`data:text/javascript;base64,${Buffer.from(chunks[0].code).toString('base64')}`);
  const directory = mkdtempSync(join(tmpdir(), 'mitomein-guest-link-once-'));
  let summary;
  try {
    chmodSync(directory, 0o700);
    const call = (action, input) => {
      const child = spawnSync(join(root, 'target/debug/mitomein'), ['guest-key', action, '--store-dir', directory], {
        input: input && JSON.stringify(input), encoding: 'utf8', maxBuffer: 16384, timeout: 10000,
        env: { HOME: join(directory, 'unused-home'), XDG_RUNTIME_DIR: join(directory, 'unused-runtime') },
      });
      if (child.error || child.status !== 0 || child.stderr !== '') throw new Error('Trial CLI unavailable');
      return JSON.parse(child.stdout);
    };
    const guest = call('init');
    const now = Math.floor(Date.now() / 1000);
    const request = { brokerOrigin: 'https://guest-link-trial.invalid', challenge: randomBytes(32).toString('base64url'),
      issuedAt: now, expiresAt: now + 120, host: 'synthetic-guest-link-host', vm: values.vm.toLowerCase(), workload: 'synthetic-guest-link-workload' };
    const packet = call('registration-pop', request);
    const context = { ...request, uid: process.getuid(), now: Math.floor(Date.now() / 1000) };
    const { challenge } = await prepareGuestLink(packet, context, guest.thumbprint);
    if (!offline) {
      // The only transport call: digest only, no packet/key/UID; never retry on any outcome.
      transportAttempted = true;
      const response = spawnSync('python3', [fileURLToPath(new URL('./guest.py', import.meta.url)),
        '--signed-challenge', challenge, '--port', '50099', '--timeout', '15'],
      { encoding: 'utf8', maxBuffer: 8192, timeout: 17000 });
      if (response.error || response.status !== 0 || response.stderr !== '') throw new Error('Trial transport failed');
      await verifyGuestLink(packet, { ...context, now: Math.floor(Date.now() / 1000) }, guest.thumbprint,
        response.stdout, values.fingerprint);
    }
    summary = { result: offline ? 'trial-guest-link-offline-ready' : 'trial-guest-link-verified',
      guestPossessionVerified: true, transportAttempted, observationVerified: !offline,
      hostObservedUid: false, relayExcluded: false, humanApprovalVerified: false,
      productRegistration: false, tpmProvenanceVerified: false };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
  // Do not emit packet material, identifiers, thumbprints, or subprocess diagnostics.
  console.log(JSON.stringify(summary));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch(() => {
    console.error(JSON.stringify({ result: 'trial-guest-link-not-verified', transportAttempted, productRegistration: false }));
    process.exitCode = 1;
  });
}
