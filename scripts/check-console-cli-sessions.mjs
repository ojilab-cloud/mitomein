import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { build } from 'vite';
import { chromium } from 'playwright-core';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';

// Real browser + CLI + Broker/workerd/D1; OP, GitHub and TLS are local synthetic fixtures.
await build({ root: resolve('apps/console'), configFile: resolve('apps/console/vite.config.ts') });
const h = await createCliHttpsHarness({ assets: resolve('apps/console/dist') });
let browser;
try {
  const scopes = [h.scope('first'), h.scope('second')];
  const saved = [];
  const recordPaths = new Set();
  const seeds = [];
  for (const [index, scope] of scopes.entries()) {
    h.setOffset(index * 2);
    const login = await h.command(scope, { command: 'login', session: 'work', decision: 'approve', changeConfig: c => { c.label = 'same terminal'; } });
    assert.equal(login.code, 0, login.stderr);
    const path = join(scope.home, 'mitomein', 'work');
    recordPaths.add(path);
    const bytes = readFileSync(path);
    seeds.push(bytes.subarray(5, 37).toString('base64url'));
    const row = await h.db.prepare('SELECT id, expires_at FROM workload_sessions WHERE key_thumbprint = ?').bind(bytes.subarray(45, 88).toString()).first();
    assert.ok(row);
    assert.equal(Number(bytes.readBigUInt64BE(37)), row.expires_at);
    saved.push(row);
  }
  h.setOffset(0);
  assert.notEqual(saved[0].id, saved[1].id);
  assert.notEqual(saved[0].expires_at, saved[1].expires_at, 'controlled Broker clock gives distinguishable expiry');
  for (let index = 0; index < scopes.length; index++) {
    const run = await h.command(scopes[index], { session: 'work', markerName: `before-${index}` });
    assert.equal(run.code, 0, run.stderr); assert.ok(existsSync(run.marker));
  }
  browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.addCookies(h.browserCookies());
  const page = await context.newPage();
  const output = resolve('target/console-cli-sessions'); mkdirSync(output, { recursive: true });
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  // workerd serves the real build, _redirects and _headers; never synthesize a SPA fallback here.
  await page.route('**/*', async route => {
    assert.equal(new URL(route.request().url()).origin, h.origin, 'browser attempted external communication');
    await route.continue();
  });
  const document = await page.goto(h.origin + '/cli-sessions');
  assert.equal(document.status(), 200);
  assert.ok(document.headers()['content-security-policy']);
  await page.getByRole('heading', { name: 'CLI セッション', exact: true }).waitFor();
  const first = page.locator('li').filter({ has: page.locator('code', { hasText: saved[0].id }) });
  const second = page.locator('li').filter({ has: page.locator('code', { hasText: saved[1].id }) });
  await first.waitFor(); await second.waitFor();
  assert.equal(await page.locator('li').count(), 2);
  assert.equal(await first.locator('strong').textContent(), 'same terminal');
  assert.equal(await second.locator('strong').textContent(), 'same terminal');
  const mutations = () => h.requests.filter(r => r.method === 'POST' && r.path === '/v1/console/cli-sessions');
  await first.locator('summary').click();
  await first.getByRole('button', { name: 'このセッションを失効', exact: true }).click();
  const drawer = page.locator('mitomein-drawer');
  await drawer.getByRole('dialog').waitFor();
  assert.ok((await drawer.textContent()).includes(saved[0].id));
  assert.equal(mutations().length, 0, 'opening the Drawer changed state');
  await page.screenshot({ path: join(output, 'confirmation.png'), fullPage: true });
  await drawer.getByRole('button', { name: 'キャンセル', exact: true }).click();
  assert.equal(mutations().length, 0, 'canceling changed state');
  await first.getByRole('button', { name: 'このセッションを失効', exact: true }).click();
  await drawer.getByRole('button', { name: '失効する', exact: true }).click();
  await page.getByRole('status').filter({ hasText: '対象のセッションを失効しました' }).waitFor();
  await first.waitFor({ state: 'detached' }); await second.waitFor();
  assert.equal(mutations().length, 1);
  assert.deepEqual(JSON.parse(mutations()[0].body), { sessionId: saved[0].id });
  const calls = h.providerCalls;
  const denied = await h.command(scopes[0], { session: 'work', markerName: 'revoked-must-not-run' });
  assert.equal(denied.code, 4, denied.stderr);
  assert.equal(existsSync(denied.marker), false);
  assert.equal(h.providerCalls, calls, 'revoked session reached token issuance');
  const continued = await h.command(scopes[1], { session: 'work', markerName: 'other-still-runs' });
  assert.equal(continued.code, 0, continued.stderr); assert.ok(existsSync(continued.marker));
  assert.equal(h.providerCalls, calls + 1);
  const revocations = (await h.db.prepare('SELECT target_id, target_kind, human_id, human_session_id FROM revocations WHERE target_kind = ?').bind('workload_session').all()).results;
  assert.equal(revocations.length, 1); assert.equal(revocations[0].target_id, saved[0].id);
  const actor = await h.db.prepare('SELECT kind FROM human_sessions WHERE id = ?').bind(revocations[0].human_session_id).first();
  assert.equal(actor.kind, 'console');
  const tokens = (await h.browser('/v1/console/tokens')).json().tokens;
  assert.ok(tokens.length >= 2);
  assert.ok(tokens.every(token => token.status !== 'revoked'), 'session revocation must not claim token revocation');
  const reloaded = await page.reload();
  assert.equal(reloaded.status(), 200);
  assert.equal(reloaded.headers()['content-security-policy'], document.headers()['content-security-policy']);
  await second.waitFor();
  assert.equal(await page.locator('li').count(), 1);
  assert.deepEqual(errors, []);
  await h.assertSafe(seeds, recordPaths);
  await page.screenshot({ path: join(output, 'remaining-session.png'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'session IDs cause horizontal page overflow');
  await page.screenshot({ path: join(output, 'remaining-session-mobile.png'), fullPage: true });
  writeFileSync(join(output, 'results.json'), JSON.stringify({ commit: spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim(), node: process.version, browser: browser.version(), sessions: saved, revoked: saved[0].id, maintained: saved[1].id, mutationCount: mutations().length, result: 'passed', nativeAssetRouting: true, externalServices: false }, null, 2));
  console.log('Console CLI-session isolation passed: actual browser confirmation, exact-ID revocation, denied CLI issuance, same-name CLI continuation, unknown delivered-token revocation and reload persistence.');
} finally {
  await browser?.close();
  await h.close();
}

// Reuse the same real CLI/Chrome/D1 harness for per-pairing duration preferences.
const ttlResults = [];
for (const ceiling of [24, 3]) {
  const ttl = await createCliHttpsHarness({ assets: resolve('apps/console/dist'), executable: h.executable, cliSessionMaxHours: ceiling });
  let chrome;
  try {
    chrome = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
    const context = await chrome.newContext({ ignoreHTTPSErrors: true });
    await context.addCookies(ttl.browserCookies());
    const page = await context.newPage();
    const errors = [];
    const seeds = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', async route => {
      const url = route.request().url();
      if (new URL(url).origin === 'https://op.test') {
        const response = await ttl.authorize(url);
        await route.fulfill({ status: response.status, headers: Object.fromEntries(response.headers), body: await response.text() });
      } else {
        assert.equal(new URL(url).origin, ttl.origin, 'browser attempted external communication');
        await route.continue();
      }
    });
    const cases = ceiling === 24
      ? [{ name: 'omitted', selected: 6 }, { name: '24h', preference: '24h', selected: 24 },
        { name: 'owner-change-after-oidc', preference: '24h', selected: 24, change: 2, oidc: true }, { name: 'fresh-default', selected: 6 }]
      : [{ name: 'bounded', preference: '24h', selected: 3, rejectAboveCeiling: true }, { name: 'omitted-low-ceiling', selected: 3 }];
    for (const scenario of cases) {
      if (scenario.oidc) await context.clearCookies();
      const scope = ttl.scope(scenario.name);
      const before = ttl.requests.filter(r => r.path.endsWith('/decision')).length;
      const login = await ttl.command(scope, { command: 'login', session: 'work', sessionTtl: scenario.preference,
        onPairing: async pairing => {
          const locator = new URLSearchParams(new URL(pairing.url).hash.slice(1));
          const id = locator.get('cli-login');
          assert.equal(locator.get('session-ttl'), scenario.preference ?? null);
          await page.goto(pairing.url);
          if (scenario.oidc) {
            await page.getByRole('link', { name: 'ログイン', exact: true }).click();
          }
          const select = page.getByLabel('ログインの有効期間');
          await select.waitFor();
          assert.equal(await select.inputValue(), String(scenario.selected));
          assert.equal(ttl.requests.filter(r => r.path.endsWith('/decision')).length, before, 'CLI preference must not approve anything');
          if (scenario.preference) {
            assert.ok((await page.locator('main').textContent()).includes('CLI の希望：24 時間（初期選択のみ）'));
            assert.ok((await page.locator('main').textContent()).includes(`承認する有効期間：${scenario.selected} 時間`));
          } else assert.equal(await page.getByText('CLI の希望', { exact: false }).count(), 0);
          if (scenario.rejectAboveCeiling) {
            assert.equal(await select.locator('option[value="24"]').isDisabled(), true);
            assert.ok((await page.locator('main').textContent()).includes('運用上限の 3 時間までに制限'));
            const rejected = await ttl.browser(`/v1/console/cli-logins/${id}/decision`, { decision: 'approve', confirmationCode: pairing.code, sessionHours: 24 });
            assert.equal(rejected.status, 400, 'Broker must revalidate the operational ceiling at final approval');
            assert.equal(await ttl.count('workload_sessions'), 0);
          }
          if (scenario.change) {
            await select.selectOption(String(scenario.change));
            assert.ok((await page.locator('main').textContent()).includes(`承認する有効期間：${scenario.change} 時間`));
          }
          await page.screenshot({ path: resolve(`target/console-cli-sessions/ttl-${scenario.name}.png`), fullPage: true });
          await page.getByLabel('CLI 確認コード', { exact: true }).fill(pairing.code);
          await page.getByRole('button', { name: 'CLI ログインを承認', exact: true }).click();
          await page.getByRole('status').filter({ hasText: 'CLI ログインを承認しました。' }).waitFor();
        } });
      assert.equal(login.code, 0, login.stderr);
      const bytes = readFileSync(join(scope.home, 'mitomein', 'work'));
      const key = bytes.subarray(45, 88).toString();
      seeds.push(bytes.subarray(5, 37).toString('base64url'));
      const row = await ttl.db.prepare(`SELECT l.consumed_at AS started_at, w.expires_at, h.expires_at AS human_expires_at
        FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
        JOIN cli_logins l ON l.workload_session_id = w.id WHERE w.key_thumbprint = ?`).bind(key).first();
      const approvedHours = scenario.change ?? scenario.selected;
      assert.equal(row.expires_at - row.started_at, approvedHours * 3600);
      assert.equal(row.human_expires_at, row.expires_at);
      assert.equal(Number(bytes.readBigUInt64BE(37)), row.expires_at);
      const decisions = ttl.requests.filter(r => r.path.endsWith('/decision'));
      assert.equal(JSON.parse(decisions.at(-1).body).sessionHours, approvedHours);
      const logout = await ttl.command(scope, { command: 'logout', session: 'work' });
      assert.equal(logout.code, 0, logout.stderr);
      ttlResults.push({ name: scenario.name, ceiling, approvedHours, lifetimeSeconds: row.expires_at - row.started_at });
    }
    assert.deepEqual(errors, []);
    assert.equal(ttl.providerCalls, 0, 'pairing alone must not issue external credentials');
    await ttl.assertSafe(seeds);
  } finally {
    await chrome?.close();
    await ttl.close();
  }
}
writeFileSync(resolve('target/console-cli-sessions/ttl-results.json'), JSON.stringify({
  commit: spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim(), node: process.version,
  result: 'passed', externalServices: false, cases: ttlResults,
}, null, 2));
console.log('CLI session TTL passed: omitted and fresh defaults, 24h, owner change after OIDC, bounded initial selection and Broker rejection above a 3h ceiling.');
