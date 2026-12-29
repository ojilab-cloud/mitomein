import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, webcrypto } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { build, createServer } from 'vite';
import { chromium } from 'playwright-core';
import { createCliHttpsHarness } from './lib/cli-https-harness.mjs';

// Real built Console, Cookie login, Rust signer and Broker/workerd/D1. Only OP,
// TPM report and host observations are synthetic; no Windows service is claimed.
await build({ root: resolve('apps/console'), configFile: resolve('apps/console/vite.config.ts') });
const loader = await createServer({ configFile: false, server: { middlewareMode: true, hmr: false } });
const { HYPERV_PROTECTION_REPORT, HYPERV_REGISTRATION_DOMAIN } = await loader.ssrLoadModule('/apps/broker/src/domain/hyperv-registration.ts');
await loader.close();
const h = await createCliHttpsHarness({ assets: resolve('apps/console/dist') });
let browser;
const b64 = bytes => Buffer.from(bytes).toString('base64url');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = value => Buffer.from(JSON.stringify(value));
try {
  const keyStore = join(h.directory, 'guest-key'); mkdirSync(keyStore, { mode: 0o700 });
  function cli(action, input) {
    const result = spawnSync(h.executable, ['guest-key', action, '--store-dir', keyStore], {
      input: input === undefined ? undefined : JSON.stringify(input), encoding: 'utf8',
      env: { HOME: join(h.directory, 'unused-home'), XDG_RUNTIME_DIR: join(h.directory, 'unused-runtime') },
    });
    assert.equal(result.status, 0, `guest CLI ${action} failed`); assert.equal(result.stderr, '');
    return JSON.parse(result.stdout);
  }
  const publicInfo = cli('init');
  const key = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const point = await webcrypto.subtle.exportKey('raw', key.publicKey);
  async function sign(payload) { return b64(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, payload)); }
  const hostPath = '/v1/console/hyperv/hosts', guestPath = '/v1/console/hyperv/guests';
  const hostChallenge = await h.browser(hostPath + '/challenges', {}); assert.equal(hostChallenge.status, 201);
  const c = hostChallenge.json();
  const hostPayload = bytes([HYPERV_REGISTRATION_DOMAIN, h.origin, c.challenge, c.issuedAt, c.expiresAt, b64(point), HYPERV_PROTECTION_REPORT]);
  const hostPacket = { payload: b64(hostPayload), signature: await sign(hostPayload), fingerprint: digest(Buffer.from(point)), confirmedPhysicalTpm: true };
  const registeredHost = await h.browser(hostPath, hostPacket); assert.equal(registeredHost.status, 201);
  const host = registeredHost.json().id;
  const target = { host, vm: `synthetic-vm-${'v'.repeat(60)}`, uid: process.getuid(), workload: `synthetic-workload-${'w'.repeat(60)}`, thumbprint: publicInfo.thumbprint };
  const authorityTables = ['delegation_policies', 'workload_sessions', 'grants', 'issuances'];
  const before = await Promise.all(authorityTables.map(name => h.count(name)));
  browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.addCookies(h.browserCookies());
  const page = await context.newPage(); const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await context.route('**/*', async route => {
    assert.equal(new URL(route.request().url()).origin, h.origin, 'browser attempted external communication');
    await route.continue();
  });
  const document = await page.goto(h.origin + '/hyperv-hosts'); assert.equal(document.status(), 200);
  await page.getByRole('link', { name: 'Hyper-V ゲスト', exact: true }).last().click();
  await page.getByRole('heading', { name: 'Hyper-V ゲスト', exact: true }).waitFor();
  const drawer = page.locator('mitomein-drawer');
  const prepare = drawer.getByRole('button', { name: '対象を固定してチャレンジを発行', exact: true });
  const cdp = await context.newCDPSession(page);
  // The failure must be exposed inside the modal, beside a focused retry button, with the input kept.
  async function assertIssueFailure() {
    const alert = drawer.getByRole('alert').filter({ hasText: 'チャレンジを取得できませんでした。' });
    await alert.waitFor();
    const { nodes } = await cdp.send('Accessibility.getFullAXTree');
    assert.ok(nodes.some(node => !node.ignored && node.role?.value === 'alert'), 'failure must reach the accessibility tree');
    assert.equal(await prepare.evaluate(button => button === document.activeElement), true, 'retry must be focused');
    assert.equal(await alert.evaluate(element => { const r = element.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }), true);
    assert.equal(await drawer.getByLabel('VM ID', { exact: true }).inputValue(), target.vm);
    assert.equal(await drawer.getByLabel('親ホスト登録 ID', { exact: true }).inputValue(), host);
  }
  async function assertFixedTarget() {
    const region = drawer.getByRole('region', { name: '固定した登録対象', exact: true });
    assert.equal(await region.evaluate(element => element === document.activeElement), true);
    const values = await region.locator('code').evaluateAll(codes => codes.map(code => {
      const selection = getSelection(); selection.selectAllChildren(code);
      const text = selection.toString(); selection.removeAllRanges();
      const box = code.closest('mitomein-drawer').shadowRoot.querySelector('.body').getBoundingClientRect();
      return { text, inside: [...code.getClientRects()].every(r => r.left >= box.left && r.right <= box.right) };
    }));
    assert.deepEqual(values.map(v => v.text), [host, hostPacket.fingerprint, target.vm, String(target.uid), target.workload, target.thumbprint]);
    assert.ok(values.every(v => v.inside), 'fixed values must wrap inside the drawer');
  }
  async function fill() {
    await page.getByRole('button', { name: 'ゲストを登録', exact: true }).click();
    await drawer.getByLabel('親ホスト登録 ID', { exact: true }).selectOption(host);
    await drawer.getByLabel('VM ID', { exact: true }).fill(target.vm);
    await drawer.getByLabel('数値 UID', { exact: true }).fill(String(target.uid));
    await drawer.getByLabel('Workload', { exact: true }).fill(target.workload);
    const fingerprint = drawer.getByLabel('別経路で確認したゲスト鍵指紋（43文字）', { exact: true });
    assert.equal(await fingerprint.inputValue(), '', 'fingerprint must be independently entered');
    await fingerprint.fill(target.thumbprint);
  }
  async function begin() {
    await fill();
    await prepare.focus(); await prepare.press('Enter');
    const challengeField = drawer.getByLabel('ゲスト CLI へ転送するチャレンジ JSON', { exact: true });
    await challengeField.waitFor();
    const challenge = JSON.parse(await challengeField.inputValue());
    assert.equal(await drawer.getByLabel('VM ID', { exact: true }).count(), 0);
    await assertFixedTarget();
    const pop = cli('registration-pop', challenge);
    const popDigest = digest(bytes(['mitomein-hyperv-guest-pop-digest-v1', pop.payload, pop.signature]));
    async function observed(overrides = {}) {
      const o = { host, vm: target.vm, ...overrides };
      const payload = bytes(['mitomein-hyperv-guest-observation-v1', h.origin, o.host, o.vm, challenge.challenge, popDigest, challenge.issuedAt, challenge.expiresAt]);
      return { payload: b64(payload), signature: await sign(payload) };
    }
    return { challenge, pop, observation: await observed(), wrongHost: await observed({ host: crypto.randomUUID() }) };
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await fill();
  await page.route('**/hyperv/guests/challenges', route => route.abort(), { times: 1 });
  await prepare.press('Enter'); await assertIssueFailure();
  await prepare.press('Enter');
  await drawer.getByLabel('ゲスト CLI へ転送するチャレンジ JSON', { exact: true }).waitFor();
  assert.equal(await drawer.getByRole('alert').count(), 0);
  await assertFixedTarget();
  await drawer.getByRole('button', { name: '対象を変更', exact: true }).click();
  assert.equal(await drawer.getByLabel('親ホスト登録 ID', { exact: true }).inputValue(), host);
  await drawer.getByRole('button', { name: 'キャンセル', exact: true }).click();
  await page.setViewportSize({ width: 1280, height: 900 });
  const draft = await begin();
  await drawer.getByLabel('ゲスト鍵所持証明 JSON', { exact: true }).fill(JSON.stringify(draft.pop));
  await drawer.getByLabel('ホスト観測署名 JSON', { exact: true }).fill(JSON.stringify(draft.observation));
  await drawer.getByRole('checkbox').check();
  await drawer.getByRole('button', { name: '対象を変更', exact: true }).click();
  assert.equal(await drawer.getByLabel('ゲスト CLI へ転送するチャレンジ JSON', { exact: true }).count(), 0);
  await drawer.getByRole('button', { name: 'キャンセル', exact: true }).click();
  assert.equal(await h.count('hyperv_guests'), 0);
  const good = await begin();
  const candidate = { target, challenge: good.challenge.challenge, issuedAt: good.challenge.issuedAt, expiresAt: good.challenge.expiresAt,
    pop: good.pop, observation: good.observation, confirmed: true };
  const rejected = async body => { assert.equal((await h.browser(guestPath, body)).status, 409); assert.equal(await h.count('hyperv_guests'), 0); };
  await rejected({ ...candidate, confirmed: false });
  await rejected({ ...candidate, target: { ...target, thumbprint: b64(Buffer.alloc(32, 5)) } });
  await rejected({ ...candidate, target: { ...target, host: crypto.randomUUID() } });
  await rejected({ ...candidate, target: { ...target, vm: 'different-vm' } });
  await rejected({ ...candidate, target: { ...target, uid: target.uid + 1 } });
  await rejected({ ...candidate, target: { ...target, workload: 'different-workload' } });
  await rejected({ ...candidate, observation: good.wrongHost });
  const fields = [['ゲスト鍵所持証明 JSON', good.pop], ['ホスト観測署名 JSON', good.observation]];
  for (const [label, value] of fields) await drawer.getByLabel(label, { exact: true }).fill(JSON.stringify(value));
  const submit = drawer.getByRole('button', { name: 'ゲストを登録', exact: true });
  assert.equal(await submit.isDisabled(), true); assert.equal(await drawer.getByRole('checkbox').isChecked(), false);
  await drawer.getByRole('checkbox').check();
  await drawer.getByLabel('ホスト観測署名 JSON', { exact: true }).fill(JSON.stringify(good.observation) + ' ');
  assert.equal(await drawer.getByRole('checkbox').isChecked(), false);
  await drawer.getByRole('checkbox').check();
  await submit.evaluate(button => { button.click(); button.click(); });
  await page.getByText('ゲストを登録しました。', { exact: true }).waitFor();
  let list = (await h.browser(guestPath)).json().guests; assert.equal(list.length, 1);
  const firstId = list[0].id;
  assert.deepEqual(Object.keys(list[0]).sort(), ['id', 'host', 'vm', 'uid', 'workload', 'thumbprint', 'createdAt', 'revokedAt', 'hostRevokedAt'].sort());
  assert.equal(await h.count('hyperv_guest_actions'), 1, 'double activation must submit only once');
  const reloaded = await page.reload(); assert.equal(reloaded.status(), 200); assert.ok(reloaded.headers()['content-security-policy']);
  await page.locator('main').getByText(firstId, { exact: true }).waitFor();
  async function openRemoval(id) {
    const row = page.locator('main li').filter({ has: page.locator('strong code', { hasText: id }) });
    await row.locator('summary').click();
    await row.getByRole('button', { name: 'ゲスト登録の解除', exact: true }).click();
  }
  await openRemoval(firstId);
  await drawer.getByRole('button', { name: 'キャンセル', exact: true }).click();
  assert.equal((await h.browser(guestPath)).json().guests[0].revokedAt, null);
  await page.getByRole('button', { name: 'ゲスト登録の解除', exact: true }).click();
  await drawer.getByRole('checkbox').check();
  await drawer.getByRole('button', { name: '解除する', exact: true }).click();
  await page.getByText('ゲスト登録を解除しました。', { exact: true }).waitFor();
  assert.equal((await h.browser(guestPath, candidate)).status, 409);
  const fresh = await begin();
  for (const [label, value] of [['ゲスト鍵所持証明 JSON', fresh.pop], ['ホスト観測署名 JSON', fresh.observation]]) await drawer.getByLabel(label, { exact: true }).fill(JSON.stringify(value));
  await drawer.getByRole('checkbox').focus(); await drawer.getByRole('checkbox').press('Space');
  const finalSubmit = drawer.getByRole('button', { name: 'ゲストを登録', exact: true });
  await finalSubmit.focus(); await finalSubmit.press('Enter');
  await page.getByText('ゲストを登録しました。', { exact: true }).waitFor();
  list = (await h.browser(guestPath)).json().guests; assert.equal(list.length, 2);
  const secondId = list.find(g => g.revokedAt === null).id; assert.notEqual(secondId, firstId);
  await fill();
  assert.equal((await h.browser(hostPath + '/removals', { id: host, confirmed: true })).status, 200);
  const refused = page.waitForResponse(response => response.url().endsWith('/hyperv/guests/challenges'));
  await prepare.press('Enter');
  assert.equal((await refused).status(), 409); await assertIssueFailure();
  await page.reload();
  const unavailableGuest = page.locator('main li').filter({ has: page.locator('strong code', { hasText: secondId }) });
  await unavailableGuest.waitFor();
  assert.ok((await unavailableGuest.textContent()).includes('親ホスト解除済み・利用不能'));
  assert.deepEqual(await Promise.all(authorityTables.map(name => h.count(name))), before, 'registration must not create authority or sessions');
  const storage = await page.evaluate(() => JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage }, url: location.href }));
  const packets = [hostPacket, draft.pop, draft.observation, draft.wrongHost, good.pop, good.observation, good.wrongHost, fresh.pop, fresh.observation, fresh.wrongHost];
  const secrets = [c.challenge, draft.challenge.challenge, good.challenge.challenge, fresh.challenge.challenge,
    ...packets.flatMap(packet => [packet.payload, packet.signature]), ...h.browserCookies().map(cookie => cookie.value).filter(value => value.length > 0)];
  for (const secret of secrets) assert.equal(storage.includes(secret), false);
  await h.assertSafe(secrets);
  assert.deepEqual(errors, []);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  console.log(`PASS Hyper-V guest Console: real Chrome ${browser.version()}, CLI challenge acceptance and PoP, workerd/D1, fixed owner/host/target, removal/re-registration, parent revocation, no authority or packet persistence; ${process.version}.`);
} finally { await browser?.close(); await h.close(); }
