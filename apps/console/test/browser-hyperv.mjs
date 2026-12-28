// Built Console in real Chrome, with all requests intercepted. No external services or secrets.
import assert from 'node:assert/strict';
import { readFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { chromium } from 'playwright-core';
const dist = resolve('apps/console/dist');
const html = await readFile(resolve(dist, 'index.html'), 'utf8');
const files = new Map([['/hyperv-hosts', ['text/html', Buffer.from(html)]]]);
for (const [path, type] of [[/src="([^"]+\.js)"/.exec(html)[1], 'text/javascript'], [/href="([^"]+\.css)"/.exec(html)[1], 'text/css'], ['/seal.svg', 'image/svg+xml'], ['/manifest.webmanifest', 'application/manifest+json']]) files.set(path, [type, await readFile(resolve(dist, `.${path}`))]);
const csp = /Content-Security-Policy: (.+)/i.exec(await readFile(resolve(dist, '_headers'), 'utf8'))[1];
const origin = 'https://console.test';
const output = resolve('target/console-hyperv-browser'); await mkdir(output, { recursive: true });
const browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
try {
  for (const width of [1280, 390]) {
    const context = await browser.newContext({ viewport: { width, height: 900 } });
    const page = await context.newPage(); const errors = [], external = [], mutations = [];
    const point = Buffer.from([4, ...Array(64).fill(0)]), fingerprint = createHash('sha256').update(point).digest('hex');
    const id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; let hosts = [], challenge, packet, removalStatus = 409;
    page.on('pageerror', error => errors.push(error.message));
    await context.route('**/*', async route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== origin) { external.push(url.href); return route.abort(); }
      const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
      if (url.pathname === '/v1/console/session') return json({ authenticated: true });
      if (url.pathname === '/v1/console/delegation' && request.method() === 'HEAD') return route.fulfill({ status: 403 });
      if (url.pathname.startsWith('/v1/console/hyperv/hosts')) {
        if (request.method() === 'GET') return json({ hosts });
        const body = request.postDataJSON(); mutations.push([url.pathname, body]);
        if (url.pathname.endsWith('/challenges')) {
          assert.deepEqual(body, {});
          const now = Math.floor(Date.now() / 1000);
          challenge = { challenge: 'a'.repeat(43), brokerOrigin: origin, issuedAt: now, expiresAt: now + 300 };
          packet = { payload: Buffer.from(JSON.stringify(['mitomein-hyperv-host-registration-v1', origin, challenge.challenge, now, now + 300, point.toString('base64url'), []])).toString('base64url'), signature: Buffer.alloc(64).toString('base64url') };
          return json(challenge, 201);
        }
        if (url.pathname.endsWith('/removals')) {
          assert.deepEqual(body, { id, confirmed: true });
          if (removalStatus === 409) return json({}, 409);
          hosts = hosts.map(host => ({ ...host, revokedAt: Math.floor(Date.now() / 1000) })); return json({ id, revoked: true }, 200);
        }
        assert.deepEqual(body, { ...packet, fingerprint, confirmedPhysicalTpm: true });
        hosts = [{ id, fingerprint, createdAt: challenge.issuedAt, revokedAt: null }]; return json({ id }, 201);
      }
      const file = files.get(url.pathname);
      return file ? route.fulfill({ contentType: file[0], body: file[1], headers: { 'Content-Security-Policy': csp } }) : route.abort();
    });
    await page.goto(`${origin}/hyperv-hosts`);
    await page.getByRole('heading', { name: 'Hyper-V ホスト', exact: true }).waitFor();
    const add = page.getByRole('button', { name: 'ホストを登録', exact: true });
    await add.focus(); await add.press('Enter');
    const drawer = page.locator('mitomein-drawer');
    await page.getByRole('dialog', { name: 'ホストを登録', exact: true }).waitFor();
    await drawer.getByLabel('登録署名パケット JSON', { exact: true }).waitFor();
    const challengeText = await drawer.getByLabel('物理ホストへ転送するチャレンジ JSON', { exact: true }).inputValue();
    assert.deepEqual(JSON.parse(challengeText), challenge);
    const packetField = drawer.getByLabel('登録署名パケット JSON', { exact: true });
    await packetField.fill(JSON.stringify(packet));
    await page.evaluate(() => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      crypto.subtle.digest = (...args) => new Promise(resolve => { window.releaseDigest = async () => { crypto.subtle.digest = digest; resolve(await digest(...args)); }; });
    });
    await drawer.getByRole('button', { name: '公開鍵指紋を表示', exact: true }).click();
    await packetField.fill('{}');
    await page.evaluate(() => window.releaseDigest());
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(resolve)));
    assert.equal(await drawer.getByLabel('別経路で確認した指紋（64桁）', { exact: true }).count(), 0, 'A stale digest cannot restore a changed candidate');
    await packetField.fill(JSON.stringify(packet));
    await drawer.getByRole('button', { name: '公開鍵指紋を表示', exact: true }).click();
    await drawer.getByText(fingerprint, { exact: true }).waitFor();
    const expected = drawer.getByLabel('別経路で確認した指紋（64桁）', { exact: true });
    assert.equal(await expected.inputValue(), ''); assert.equal(await drawer.getByRole('checkbox').isChecked(), false);
    const submit = drawer.getByRole('button', { name: 'ホストを登録', exact: true });
    assert.equal(await submit.isDisabled(), true);
    await expected.fill('b'.repeat(64)); await drawer.getByRole('checkbox').check(); assert.equal(await submit.isDisabled(), true);
    await expected.fill(fingerprint); assert.equal(await drawer.getByRole('checkbox').isChecked(), false);
    await drawer.getByRole('checkbox').focus(); await drawer.getByRole('checkbox').press('Space');
    assert.equal(await submit.isEnabled(), true);
    await packetField.fill(JSON.stringify(packet) + ' ');
    assert.equal(await expected.count(), 0);
    await drawer.getByRole('button', { name: '公開鍵指紋を表示', exact: true }).click();
    await expected.waitFor(); assert.equal(await expected.inputValue(), '');
    assert.equal(await drawer.getByRole('checkbox').isChecked(), false);
    await expected.fill(fingerprint); await drawer.getByRole('checkbox').focus(); await drawer.getByRole('checkbox').press('Space');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    await page.screenshot({ path: resolve(output, `register-${width}.png`), fullPage: true });
    await submit.evaluate(element => { element.click(); element.click(); });
    await page.getByText('ホストを登録しました。', { exact: true }).waitFor();
    assert.equal(mutations.filter(([path]) => path === '/v1/console/hyperv/hosts').length, 1, 'A double activation submits once');
    await page.getByRole('button', { name: 'ホストを登録', exact: true }).waitFor({ state: 'visible' });
    await page.reload(); await page.locator('main li').getByText(id, { exact: true }).waitFor();
    const summary = page.locator('main summary'); await summary.focus(); await summary.press('Enter');
    const remove = page.getByRole('button', { name: 'ホスト登録の解除', exact: true }); await remove.focus(); await remove.press('Enter');
    await page.getByRole('dialog', { name: 'ホスト登録の解除', exact: true }).waitFor();
    assert.equal(await drawer.getByText(id, { exact: true }).isVisible(), true);
    const confirm = drawer.getByRole('button', { name: '解除する', exact: true }); assert.equal(await confirm.isDisabled(), true);
    const beforeCancel = mutations.length; await page.getByRole('dialog').press('Escape'); await drawer.waitFor({ state: 'detached' });
    assert.equal(mutations.length, beforeCancel); assert.equal(await remove.evaluate(element => element === document.activeElement), true);
    await remove.press('Enter'); await drawer.getByRole('checkbox').check(); await confirm.click();
    await page.getByText('操作結果を確認できません。自動再送はしません。登録情報を再取得して結果を確認してください。', { exact: true }).waitFor();
    assert.equal(mutations.length, beforeCancel + 1);
    removalStatus = 201;
    await page.locator('main summary').click();
    await page.getByRole('button', { name: 'ホスト登録の解除', exact: true }).click(); await drawer.getByRole('checkbox').check();
    await page.screenshot({ path: resolve(output, `remove-${width}.png`), fullPage: true }); await confirm.click();
    await page.getByText('ホスト登録を解除しました。', { exact: true }).waitFor();
    await page.reload(); await page.getByText('解除済み', { exact: false }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'ホスト登録の解除', exact: true }).count(), 0);
    assert.equal(mutations.length, beforeCancel + 2);
    const storage = await page.evaluate(() => ({ local: { ...localStorage }, session: { ...sessionStorage }, url: location.href }));
    assert.equal(JSON.stringify(storage).includes(packet.payload), false); assert.equal(JSON.stringify(storage).includes(packet.signature), false);
    assert.deepEqual(external, []); assert.deepEqual(errors, []);
    console.log(`PASS Hyper-V Console ${width}px: manual packet, full fingerprint, consent, keyboard, cancel, conflict, reload, storage, CSP; Chrome ${browser.version()}`);
    await context.close();
  }
} finally { await browser.close(); }
