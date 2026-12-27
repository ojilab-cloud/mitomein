// Optional real-Chrome check with synthetic API responses; no Broker or external services.
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { fixture } from "./fixtures.ts";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const output = resolve("target/console-shell-browser");
await mkdir(output, { recursive: true });
const dist = resolve("apps/console/dist");
const html = await readFile(resolve(dist, "index.html"), "utf8");
const jsPath = /src="([^"]+\.js)"/.exec(html)[1];
const cssPath = /href="([^"]+\.css)"/.exec(html)[1];
const files = new Map();
for (const [path, type] of [[jsPath, 'text/javascript'], [cssPath, 'text/css'], ['/seal.svg', 'image/svg+xml'], ['/manifest.webmanifest', 'application/manifest+json']]) {
  files.set(path, [type, await readFile(resolve(dist, `.${path}`))]);
}
const csp = /Content-Security-Policy: (.+)/i.exec(await readFile(resolve(dist, '_headers'), 'utf8'))[1];
const origin = 'https://console.test/';
for (const path of ['/', '/requests', '/requests/history', '/policies', '/integrations']) files.set(path, ['text/html; charset=utf-8', Buffer.from(html)]);
const browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
try {
  const page = await browser.newPage();
  page.on('pageerror', error => console.error(error));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    const file = url.origin === new URL(origin).origin && files.get(url.pathname);
    return file ? route.fulfill({ contentType: file[0], body: file[1], headers: { 'Content-Security-Policy': csp } }) : route.abort();
  });
  const session = await page.context().newCDPSession(page);
  const send = session.send.bind(session);
  const evaluate = expression => page.evaluate(expression);
  async function wait(expression) {
    await evaluate(`new Promise((resolve, reject) => { const end = Date.now() + 5000; function check() { if (${expression}) resolve(); else if (Date.now() > end) reject(new Error('UI timeout')); else requestAnimationFrame(check); } check(); })`);
  }
  async function click(label) {
    await evaluate(`(() => { const button = [...document.querySelectorAll('button, a')].find(b => b.getAttribute('aria-label') === ${JSON.stringify(label)} || b.textContent === ${JSON.stringify(label)}); if (!button || !button.getClientRects().length) throw new Error('Missing visible button: ${label}'); button.focus(); button.click(); })()`);
  }
  async function screenshot(name) {
    const image = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    await writeFile(resolve(output, `${name}.png`), Buffer.from(image.data, "base64"));
  }
  async function exercisePresets(width) {
    const manage = () => evaluate("[...document.querySelectorAll('summary')].find(s => s.textContent === 'Permission Set 管理').click()");
    async function input(label, value, change = false) {
      await evaluate(`(() => { const input = [...document.querySelectorAll('label')].find(l => l.firstChild?.textContent === ${JSON.stringify(label)}).querySelector('input, select'); input.value = ${JSON.stringify(value)}; ${change ? "input.dispatchEvent(new Event('change'));" : ""} })()`);
    }
    await manage();
    assert.equal(await evaluate("document.querySelector('main').textContent.includes('future_permission · unknown · 上限 write · 利用不可')"), true);
    await click("repository-writer を複製");
    await input("Permission Set 名", "team-writer"); await click("Permission Set を保存");
    await wait("window.presetCatalog.presets.some(row => row.name === 'team-writer') && document.querySelector('main').textContent.includes('Permission Set を保存しました')");
    assert.deepEqual(await evaluate("window.lastPresetMutation.permissions"), ['metadata:read', 'contents:read', 'contents:write']);
    await manage(); await click("team-writer を更新");
    await evaluate("[...document.querySelectorAll('label')].find(l => l.firstChild?.textContent.startsWith('contents:read (')).querySelector('input').checked = false; window.presetFailure = 409");
    await click("Permission Set を保存"); await wait("document.querySelector('main').textContent.includes('競合: 再取得')");
    assert.equal(await evaluate("window.presetCatalog.presets.find(row => row.name === 'team-writer').version"), 1);
    await evaluate("window.presetFailure = 400"); await click("Permission Set を保存");
    await wait("document.querySelector('main').textContent.includes('古い提案は保存できません')");
    await evaluate("window.presetFailure = 0"); await click("Permission Set を保存");
    await wait("window.presetCatalog.presets.some(row => row.name === 'team-writer' && row.version === 2) && document.querySelector('main').textContent.includes('Permission Set を保存しました')");
    assert.deepEqual(await evaluate("window.lastPresetMutation.permissions"), ['metadata:read', 'contents:write']);
    await manage();
    const beforeProposal = await evaluate("window.calls.filter(([, method]) => method === 'POST').length");
    await click("提案 1 を確認");
    assert.equal(await evaluate("window.calls.filter(([, method]) => method === 'POST').length"), beforeProposal);
    await click("Permission Set を保存");
    await wait("window.presetCatalog.presets.some(row => row.name === 'workflow-only') && document.querySelector('main').textContent.includes('Permission Set を保存しました')");
    assert.deepEqual(await evaluate("window.lastPresetMutation.permissions"), ['workflows:write']);
    await manage(); await click("team-writer を削除");
    assert.equal(await evaluate("window.presetCatalog.presets.some(row => row.name === 'team-writer')"), true);
    await click("Permission Set の削除を確定");
    await wait("!window.presetCatalog.presets.some(row => row.name === 'team-writer') && document.querySelector('main').textContent.includes('Permission Set を保存しました')");
    await click("ポリシーを作成");
    await input("Permission Set", "GitHub / workflow-only v1", true);
    assert.equal(await evaluate("[...document.querySelectorAll('label')].find(l => l.firstChild?.textContent === 'Permission Set 効果').querySelector('option[value=Permit]') === null"), true);
    await input("Permission Set", "GitHub / repository-writer v1", true);
    await input("Permission Set 対象", "repositories", true);
    assert.equal(await evaluate("[...document.querySelectorAll('label')].find(l => l.firstChild?.textContent === 'Permission Set 組織').querySelector('select').value"), 'example-org (88)');
    assert.equal(await evaluate("[...document.querySelectorAll('label')].find(l => l.firstChild?.textContent === 'Permission Set 対象 ID').querySelector('input').value"), '');
    assert.equal(await evaluate("[...document.querySelectorAll('label')].find(l => l.firstChild?.textContent === 'Permission Set 対象 ID').querySelector('input').required"), false);
    await input("Permission Set 効果", "Deny");
    await click("Permission Set を下書きに追加");
    assert.equal(await evaluate("document.querySelector('main').textContent.includes('効果が競合')"), true);
    await input("Permission Set 効果", "Permit"); await click("Permission Set を下書きに追加");
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true); await screenshot(`presets-${width}`);
    await click("下書き保存");
    await wait("window.lastMutation?.kind === 'policy_version_create' && document.querySelector('main').textContent.includes('未承認 1')");
    assert.deepEqual(await evaluate("window.lastMutation.policy.presetBindings"), [{ provider: 'github', name: 'repository-writer', version: 1, resource: 'github:repositories:88', effect: 'Permit' }]);
    assert.equal(await evaluate("window.lastMutation.policy.rules.some(row => row.resource === 'github:repositories:88' && row.operation === 'github:contents:write' && row.effect === 'Permit')"), true);
    assert.equal(await evaluate("window.authorityState.approvals.length"), 3);
    await evaluate("[...document.querySelectorAll('summary')].find(s => s.textContent === '未承認 1').click()");
    assert.equal(await evaluate("document.querySelector('main').innerText.includes('セット参照を追加: GitHub / repository-writer v1')"), true); await screenshot(`presets-approval-${width}`);
    await evaluate("window.presetCatalog.presets = window.presetCatalog.presets.filter(row => row.name !== 'repository-writer')");
    await click("再取得"); await wait("!document.querySelector('.authority-screen fieldset').disabled && document.querySelector('main').textContent.includes('GitHub / repository-writer v1')");
    await click("ポリシーを作成");
    await page.locator('.authority-capability').filter({ hasText: 'github:repositories:88' }).filter({ hasText: 'github:contents:write' }).getByRole('button', { name: '削除' }).click({ timeout: 3000 });
    await click("下書き保存");
    await wait("window.authorityState.policies.length === 5 && document.querySelector('main').textContent.includes('未承認 2')");
    assert.deepEqual(await evaluate("window.lastMutation.policy.presetBindings"), []);
    assert.equal(await evaluate("window.lastMutation.policy.rules.some(row => row.operation === 'github:metadata:read' && row.resource === 'github:repositories:88')"), true);
  }
  await send("Page.enable");
  await send("Page.bringToFront");
  await send("Emulation.setFocusEmulationEnabled", { enabled: true });
  const request = fixture();
  request.content.requestId = 'B'.repeat(43);
  await send("Page.addScriptToEvaluateOnNewDocument", { source: `
    const request = ${JSON.stringify(request)};
    window.calls = [];
    window.expired = false;
    window.linked = true;
    window.bound = true;
    window.presetCatalog = {
      presets: [{ provider: 'github', name: 'repository-writer', version: 1, builtin: true, permissions: ['metadata:read', 'contents:read', 'contents:write'] }],
      permissions: [
        { name: 'metadata', level: 'read', resource: 'repository', levels: ['read'], mandatory: false },
        { name: 'contents', level: 'write', resource: 'repository', levels: ['read', 'write'], mandatory: false },
        { name: 'workflows', level: 'write', resource: 'repository', levels: ['write'], mandatory: true },
        { name: 'members', level: 'write', resource: 'organization', levels: ['read', 'write'], mandatory: true },
        { name: 'future_permission', level: 'write', resource: 'unknown', levels: [], mandatory: true },
      ],
      proposals: [{ provider: 'github', name: 'workflow-only', baseVersion: 0, permissions: ['workflows:write'] }],
    };
    window.adminStatus = Number(location.hash.split('admin-status=')[1]) || 200;
    const humanId = 'h'.repeat(43);
    const capability = { resource: 'github:repository:123', operation: 'github:contents:read' };
    const mandatory = { resource: 'github:repository:123', operation: 'github:workflows:write' };
    const policy = effect => JSON.stringify({ delegator: humanId, principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 1700000000, maxGrantDuration: 600, rules: [{ ...capability, effect }, { ...mandatory, effect: 'Deny' }] });
    window.authorityState = { administratorId: 'a'.repeat(43), now: 1797854400,
      humans: [{ id: humanId, issuer: 'https://op.test', subject: 'owner-subject-with-a-long-name' }],
      administrators: [], actions: [],
      delegations: [],
      policies: [{ id: 'approved', policyId: 'human:' + humanId, version: 1, content: policy('Permit'), expiresAt: 4102444800, revokedAt: null },
        { id: 'draft', policyId: 'human:' + humanId, version: 2, content: policy('Deny'), expiresAt: 4102444800, revokedAt: null }],
      approvals: [{ id: 'approval', policyVersionId: 'approved', humanId, authorityReference: 'administrator:former', approvedAt: 1700000000, expiresAt: 4102444800, revokedAt: null }] };
    window.fetch = async (path, init = {}) => {
      window.calls.push([String(path), init.method ?? 'GET']);
      if (window.expired) return new Response(null, { status: 401 });
      if (path.endsWith('/admin')) return window.adminStatus === 200 ? Response.json(window.authorityState) : new Response(null, { status: window.adminStatus });
      if (path.endsWith('/admin/actions')) {
        const body = JSON.parse(init.body);
        const action = { id: body.id, kind: body.kind, actorHumanId: humanId, actorAdministratorId: 'a'.repeat(43), actorSessionId: 's'.repeat(43), targetHumanId: body.targetHumanId, targetId: body.targetId, replacesId: body.replacesId ?? null, payload: JSON.stringify(body.policy ?? { capabilities: body.capabilities ?? [] }), expiresAt: body.expiresAt ?? null, occurredAt: window.authorityState.now };
        window.authorityState.actions.unshift(action);
        if (body.kind === 'policy_version_create') {
          window.authorityState.policies.push({ id: body.targetId, policyId: 'human:' + humanId, version: Math.max(...window.authorityState.policies.map(row => row.version)) + 1, content: JSON.stringify(body.policy), expiresAt: body.expiresAt, revokedAt: null });
        }
        if (body.kind === 'policy_approve') {
          window.authorityState.policies.find(row => row.id === body.replacesId).revokedAt = window.authorityState.now;
          window.authorityState.approvals.push({ id: body.id, policyVersionId: body.targetId, humanId, authorityReference: 'administrator:current', approvedAt: window.authorityState.now, expiresAt: body.expiresAt, revokedAt: null });
        }
        window.lastMutation = body;
        return Response.json({ action }, { status: 201 });
      }
      if (path.endsWith('/presets')) {
        if (init.method === 'POST') {
          const change = JSON.parse(init.body);
          window.lastPresetMutation = change;
          if (window.presetFailure) return new Response(null, { status: window.presetFailure });
          const current = window.presetCatalog.presets.find(row => row.name === change.name);
          if ((current?.version ?? 0) !== change.baseVersion) return new Response(null, { status: 409 });
          window.presetCatalog.presets = window.presetCatalog.presets.filter(row => row.name !== change.name);
          if (change.permissions.length) window.presetCatalog.presets.push({ provider: 'github', name: change.name, version: change.baseVersion + 1, builtin: false, permissions: change.permissions });
          window.presetCatalog.proposals = window.presetCatalog.proposals.filter(row => row.name !== change.name);
          return Response.json({ ok: true }, { status: 201 });
        }
        return Response.json(window.presetCatalog);
      }
      if (path.endsWith('/session')) return Response.json({ authenticated: true });
      if (path.endsWith('/requests?state=pending')) return Response.json({ requests: [request], nextCursor: null });
      if (path.endsWith('/requests/' + request.content.requestId)) return Response.json(request);
      if (path.includes('/cli-logins/')) return Response.json({ label: 'ssh-build-host', initiatorIp: '192.0.2.1', initiatorCountry: 'JP', createdAt: 1797854400, expiresAt: 4102444800, sessionLifetimeSeconds: 3600 });
      if (path.endsWith('/github/unlink')) { window.linked = false; return Response.json({ expectedUserId: 123, linked: null }); }
      if (path.endsWith('/bindings/unbind')) { window.bound = false; return new Response(null, { status: 204 }); }
      if (path.endsWith('/github')) return Response.json({ expectedUserId: 123, linked: window.linked ? { userId: 123, login: 'octocat', linkedAt: 1797854400 } : null });
      if (path.endsWith('/github/installations')) return Response.json({ installUrl: 'https://github.com/apps/mitomein/installations/new', installations: [{ installationId: 77, accountId: 88, accountLogin: 'example-org', suspended: false, removed: false, binding: window.bound ? { id: 'b'.repeat(43), boundAt: 1797854400 } : null }] });
      return Response.json({ requests: [], nextCursor: null });
    };
  ` });
  const results = [];
  await page.goto(origin);
  await wait("location.pathname === '/requests' && document.querySelector('main li a')");
  const detail = page.locator('main li a');
  assert.equal(await detail.getAttribute('href'), `/#request=${request.content.requestId}`);
  await detail.press('Enter');
  await wait("location.pathname === '/requests' && !location.hash && document.querySelector('main h1')?.textContent === '申請の確認'");
  assert.equal(await evaluate('document.activeElement.id'), 'console-content');
  await click('承認待ち');
  await wait("document.querySelector('main h1')?.textContent === '承認待ちの申請'");
  await page.goto(`${origin}requests/history`);
  await page.reload();
  await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
  await evaluate('window.sameDocument = true');
  await click('外部連携');
  await wait("location.pathname === '/integrations' && document.querySelector('main').textContent.includes('octocat')");
  await evaluate('history.back()');
  await wait("location.pathname === '/requests/history' && document.querySelector('main h1')?.textContent === '判断の履歴'");
  await evaluate('history.forward()');
  await wait("location.pathname === '/integrations' && document.querySelector('main').textContent.includes('octocat')");
  assert.equal(await evaluate('window.sameDocument'), true);
  assert.equal(await evaluate("window.calls.some(([, method]) => method === 'POST')"), false);
  await page.goto('about:blank');
  const fallback = await send('Page.addScriptToEvaluateOnNewDocument', { source: 'Object.defineProperty(window, "navigation", { value: undefined })' });
  await page.goto(`${origin}policies`);
  await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
  await evaluate('window.sameDocument = true');
  await click('判断の履歴');
  await page.waitForURL(`${origin}requests/history`);
  await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
  assert.equal(await evaluate("!window.sameDocument && document.querySelector('main h1')?.textContent === '判断の履歴'"), true);
  await send('Page.removeScriptToEvaluateOnNewDocument', fallback);
  for (const [width, height] of [[1365, 900], [390, 844], [320, 700]]) {
    const mobile = width <= 640;
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
    await page.goto('about:blank');
    await page.goto(`${origin}#cli-login=${"A".repeat(43)}`);
    await wait("document.querySelector('input') && document.querySelector('header img').naturalWidth > 0");
    assert.equal(await evaluate("document.querySelectorAll('h1').length"), 1);
    assert.equal(await evaluate("document.querySelector('nav').hidden"), mobile);
    assert.equal(await evaluate("window.calls.some(([path]) => path.includes('/requests'))"), false);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await evaluate("document.querySelector('input').value = 'ABCD-1234'; window.approval = document.querySelector('article')");
    await screenshot(`cli-${width}`);
    await click(mobile ? "ナビゲーションを開く" : "サイドバーを折りたたむ");
    assert.equal(await evaluate("document.querySelector('input').value"), "ABCD-1234");
    if (mobile) {
      assert.equal(await evaluate("document.querySelector('main').inert"), true);
      await screenshot(`navigation-${width}`);
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
      assert.equal(await evaluate("document.activeElement.getAttribute('aria-controls')"), "console-navigation");
      assert.equal(await evaluate("document.querySelector('nav').hidden"), true);
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape" });
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r", unmodifiedText: "\r" });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
      await wait("!document.querySelector('nav').hidden");
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape" });
    } else {
      assert.equal(await evaluate("getComputedStyle(document.querySelector('.nav-label')).display"), "none");
      await screenshot(`navigation-${width}`);
    }
    await evaluate("document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new Event('blur')); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))");
    assert.equal(await evaluate("document.querySelector('article') === window.approval && document.querySelector('input').value === 'ABCD-1234'"), true);
    assert.equal(await evaluate("window.calls.length"), 3);
    if (mobile) await click("ナビゲーションを開く");
    assert.equal(await evaluate("document.querySelector('nav a[aria-label=委譲権限]') === null"), true);
    await click("ポリシー");
    await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
    assert.equal(await evaluate("document.querySelectorAll('main form').length"), 0);
    assert.equal(await evaluate("document.querySelector('main').innerText.includes('委譲')"), false);
    await screenshot(`policy-initial-${width}`);
    await click("ポリシーを作成");
    await wait("document.querySelector('.authority-screen input')");
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    assert.equal(await evaluate("[...document.querySelectorAll('label')].filter(l => l.firstChild?.textContent === '効果')[1].querySelector('select').querySelectorAll('option[value=Permit]').length"), 0);
    await screenshot(`authority-${width}`);
    await evaluate("[...document.querySelectorAll('summary')].find(s => s.textContent === '未承認 1').click()");
    await screenshot(`policy-approval-${width}`);
    await click("ポリシー v2 を承認");
    await wait("window.lastMutation?.kind === 'policy_approve' && document.querySelector('main').textContent.includes('保存済み')");
    assert.equal(await evaluate("window.lastMutation.replacesId"), "approved");
    assert.match(await evaluate("window.lastMutation.id"), /^[A-Za-z0-9_-]{43}$/);
    const beforePreset = await evaluate("window.calls.filter(([, method]) => method === 'POST').length");
    await click("組織の全リポジトリの読み取りを追加");
    assert.equal(await evaluate("window.calls.filter(([, method]) => method === 'POST').length"), beforePreset);
    assert.equal(await evaluate("[...document.querySelectorAll('label')].find(l => l.firstChild?.textContent === 'Repository ID').querySelector('input').value"), "");
    assert.equal(await evaluate("document.querySelector('main').innerText.includes('今後作成・移管されるリポジトリ')"), true);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await screenshot(`policy-org-read-${width}`);
    await click("下書き保存");
    await wait("window.lastMutation?.kind === 'policy_version_create' && document.querySelector('main').textContent.includes('未承認 1')");
    assert.deepEqual(await evaluate("window.lastMutation.policy.rules"), [
      { resource: 'github:repository:123', operation: 'github:contents:read', effect: 'Deny' },
      { resource: 'github:repository:123', operation: 'github:workflows:write', effect: 'Deny' },
      { resource: 'github:repositories:88', operation: 'github:metadata:read', effect: 'Permit' },
      { resource: 'github:repositories:88', operation: 'github:contents:read', effect: 'Permit' },
    ]);
    assert.equal(await evaluate("window.authorityState.approvals.length"), 2);
    await evaluate("[...document.querySelectorAll('summary')].find(s => s.textContent === '未承認 1').click()");
    await click("ポリシー v3 を承認");
    await wait("window.lastMutation?.kind === 'policy_approve' && document.querySelector('main').textContent.includes('保存済み')");
    assert.equal(await evaluate("window.lastMutation.replacesId"), 'draft');
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await exercisePresets(width);
    const postBeforeIntegration = await evaluate("window.calls.filter(([, method]) => method === 'POST').length");
    if (mobile) await click("ナビゲーションを開く");
    await click("外部連携");
    await wait("document.querySelector('main').textContent.includes('octocat')");
    assert.equal(await evaluate("document.querySelector('main').textContent.includes('CLI ログインの確認')"), false);
    assert.equal(await evaluate("document.querySelector('nav [aria-current=page]').getAttribute('aria-label')"), "外部連携");
    assert.equal(await evaluate("[...document.querySelectorAll('details')].every(d => !d.open)"), true);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await screenshot(`integrations-${width}`);
    await evaluate("[...document.querySelectorAll('article')].find(a => a.textContent.includes('example-org')).querySelector('li button').click()");
    await wait("!document.querySelector('main').textContent.includes('example-org')");
    await evaluate("document.querySelector('main article button:last-child').click()");
    await wait("document.querySelector('main').textContent.includes('未連携')");
    assert.equal(await evaluate("window.calls.filter(([, method]) => method === 'POST').length"), postBeforeIntegration + 2);
    if (mobile) await click("ナビゲーションを開く");
    await click("判断の履歴");
    await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
    await evaluate("window.expired = true");
    if (mobile) await click("ナビゲーションを開く");
    await click("外部連携");
    await wait("document.querySelector('main').textContent.includes('未ログイン')");
    assert.equal(await evaluate("document.querySelector('nav').hidden"), true);
    assert.equal(await evaluate("document.querySelector('main').getBoundingClientRect().width > 250"), true);
    results.push({ width, height, status: "passed" });
  }
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
  for (const status of [403, 404, 503]) {
    await page.goto('about:blank');
    await page.goto(`${origin}#admin-status=${status}`);
    await wait("document.querySelector('main h1')?.textContent === '承認待ちの申請' && window.calls.some(([path]) => path.endsWith('/admin'))");
    assert.equal(await evaluate("document.querySelector('nav a[aria-label=ポリシー]').hidden"), true);
    await click("ナビゲーションを開く"); await click("外部連携");
    await wait("document.querySelector('main').textContent.includes('octocat')");
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    results.push({ policyStatus: status, width: 390, status: "passed" });
  }
  await writeFile(resolve(output, "results.json"), JSON.stringify({ browser: await send("Browser.getVersion"), results }, null, 2));
  console.log(JSON.stringify(results));
} finally {
  await browser.close();
}
