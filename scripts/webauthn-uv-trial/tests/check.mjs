// Drives the trial with real Chrome and virtual authenticators. Says nothing about Windows Hello.
// Run only as: scripts/loopback-only.sh env -i PATH=... HOME=<empty dir> node scripts/webauthn-uv-trial/tests/check.mjs
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { RP_ID, startTrial } from '../trial.mjs';

assert.notEqual(process.getuid(), 0, 'must not be root');
assert.match(readFileSync('/proc/self/status', 'utf8'), /^CapEff:\s+0+$/m, 'must have no effective capabilities');
assert.deepEqual(readFileSync('/proc/net/dev', 'utf8').split('\n').filter(line => line.includes(':'))
  .map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');

// Another site's passkey, and another user's under the trial's own RP ID. No trial may touch either.
const existing = ['other.example', RP_ID].map(rpId => ({
  credentialId: randomBytes(32).toString('base64'), isResidentCredential: true, rpId, userHandle: randomBytes(32).toString('base64'), signCount: 7,
  privateKey: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
}));

function post(trial, path, headers = {}, method = 'POST') {
  const { host, origin, port } = new URL(trial.url);
  return new Promise((resolve, reject) => {
    httpRequest({ host: '127.0.0.1', port, path, method, headers: { host, origin, 'content-type': 'application/json', ...headers } },
      response => { response.resume(); resolve(response.statusCode); }).once('error', reject).end(method === 'POST' ? '{}' : undefined);
  });
}

const browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true });
async function run(name, { trial: options = {}, authenticator = {}, drive }) {
  const trial = await startTrial({ port: 0, ceremony: 5_000, lifetime: 20_000, ...options });
  const context = await browser.newContext();
  try {
    const page = await context.newPage(), cdp = await context.newCDPSession(page);
    page.setDefaultTimeout(10_000);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = authenticator === null ? {} : await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
      automaticPresenceSimulation: true, ...authenticator } });
    if (authenticatorId) for (const credential of existing) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential });
    // The keys the trial added, after checking that the ones before it are as they were.
    const stored = async () => {
      const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
      for (const before of existing) {
        const after = credentials.find(key => key.credentialId === before.credentialId);
        assert.deepEqual(after && Object.fromEntries(Object.keys(before).map(name => [name, after[name]])), before, 'an existing key changed');
      }
      return credentials.filter(key => !existing.some(before => before.credentialId === key.credentialId));
    };
    await page.goto(trial.url);
    await drive({ page, trial, cdp, authenticatorId, stored });
    if (authenticatorId) await stored();
    console.log(`ok   ${name}`);
  } finally { await context.close(); trial.close(); }
}

try {
  for (const algorithm of [-7, -257]) {
    await run(`one registration and one assertion verify with algorithm ${algorithm}`, {
      trial: { algorithms: [algorithm] },
      async drive({ page, trial, stored }) {
        await page.click('#create');
        await page.click('#get:enabled');
        const report = await trial.done;
        assert.deepEqual([report.result, report.algorithm, report.refusals, report.cleanup], ['verified', algorithm, 12, 'delete-created'], JSON.stringify(report));
        const keys = await stored();
        assert.deepEqual(keys.map(key => [key.rpId, key.isResidentCredential]), [[RP_ID, true]]);
        assert.equal(Buffer.from(keys[0].userHandle, 'base64').toString('base64url'), report.user);
        assert.equal(Buffer.from(keys[0].credentialId, 'base64').toString('base64url'), report.credentialId);
        assert.equal(await page.textContent('#credential'), report.credentialId);
      },
    });
  }
  await run('a reload cannot create a second key', { async drive({ page, trial, stored }) {
    await page.click('#create');
    await page.waitForSelector('#get:enabled');
    await page.reload();
    await page.click('#create');
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'StepAlreadyUsed', 'delete-created']);
    assert.equal((await stored()).length, 1);
  } });
  await run('nothing is created without a verifying platform authenticator', { authenticator: null, async drive({ page, trial }) {
    await page.click('#create');
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'NoPlatformVerification', 'nothing-created']);
  } });
  await run('a key that could be synced is refused but still reported for deletion', {
    authenticator: { defaultBackupEligibility: true },
    async drive({ page, trial, stored }) {
      await page.click('#create');
      const report = await trial.done;
      assert.deepEqual([report.result, report.reason, report.cleanup], ['refused', 'synced', 'delete-created']);
      assert.equal(Buffer.from((await stored())[0].credentialId, 'base64').toString('base64url'), report.credentialId);
    },
  });
  await run('a key not reported as discoverable is refused but still reported for deletion', { async drive({ page, trial, stored }) {
    await page.evaluate(() => {
      const { toJSON } = PublicKeyCredential.prototype;
      PublicKeyCredential.prototype.toJSON = function () { return { ...toJSON.call(this), clientExtensionResults: {} }; };
    });
    await page.click('#create');
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['refused', 'notDiscoverable', 'delete-created']);
    assert.equal(Buffer.from((await stored())[0].credentialId, 'base64').toString('base64url'), report.credentialId);
  } });
  await run('a creation left waiting is aborted before the trial expires, and a late touch creates nothing', {
    trial: { ceremony: 1000 }, authenticator: { automaticPresenceSimulation: false },
    async drive({ page, trial, cdp, authenticatorId, stored }) {
      await page.click('#create');
      const report = await trial.done;
      assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'TimeoutError', 'unknown']);
      await cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled: true });
      await sleep(1000);
      assert.deepEqual(await stored(), []);
    },
  });
  await run('options that arrive too late start no creation', { trial: { ceremony: 500 }, async drive({ page, trial, stored }) {
    await page.evaluate(() => {
      const send = globalThis.fetch;
      globalThis.fetch = async (...request) => {
        const response = await send(...request);
        if (request[0] === 'register-options') await new Promise(resolve => setTimeout(resolve, 700));
        return response;
      };
    });
    await page.click('#create');
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'TimeoutError', 'unknown']);
    assert.deepEqual(await stored(), []);
  } });
  await run('no creation starts without time to finish it', { trial: { ceremony: 20_000 }, async drive({ page, trial, stored }) {
    await page.click('#create');
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'expired', 'nothing-created']);
    assert.deepEqual(await stored(), []);
  } });
  await run('a browser that never answers leaves the cleanup unknown', { trial: { ceremony: 100, lifetime: 1000 }, async drive({ trial }) {
    assert.equal(await post(trial, `${new URL(trial.url).pathname}register-options`), 200);
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'expired', 'unknown']);
    assert.match(report.user, /^[\w-]{43}$/);
  } });
  await run('a failed user verification ends the trial', { async drive({ page, trial, cdp, authenticatorId }) {
    await page.click('#create');
    await page.waitForSelector('#get:enabled');
    await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
    await page.click('#get');
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'NotAllowedError', 'delete-created']);
  } });
  await run('other hosts, origins, paths and orders change nothing', { async drive({ trial }) {
    const { port, pathname } = new URL(trial.url);
    for (const [status, ...request] of [
      [421, pathname, { host: `localhost:${port}` }, 'GET'], [404, '/', {}, 'GET'], [404, '/register-options'],
      [403, `${pathname}register-options`, { origin: `http://localhost:${port}` }],
      [403, `${pathname}register-options`, { 'content-type': 'text/plain' }],
      [409, `${pathname}register`], [409, `${pathname}assert-options`],
      // The refusals above must not have spent the first step.
      [200, `${pathname}register-options`],
    ]) assert.equal(await post(trial, ...request), status, JSON.stringify(request.slice(1)));
  } });
  await run('an unused trial expires', { trial: { lifetime: 1 }, async drive({ trial }) {
    const report = await trial.done;
    assert.deepEqual([report.result, report.reason, report.cleanup], ['stopped', 'expired', 'nothing-created']);
  } });
  console.log(`PASS trial server: Chrome ${browser.version()}, virtual authenticators only; ${process.version}.`);
} finally { await browser.close(); }
