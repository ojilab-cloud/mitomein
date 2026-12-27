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
for (const path of ['/', '/requests', '/requests/history', '/policies', '/permission-sets', '/integrations']) files.set(path, ['text/html; charset=utf-8', Buffer.from(html)]);
const browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
try {
  const page = await browser.newPage();
  const pageErrors = [];
  page.on('pageerror', error => { pageErrors.push(error.message); console.error(error); });
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    const file = url.origin === new URL(origin).origin && files.get(url.pathname);
    return file ? route.fulfill({ contentType: file[0], body: file[1], headers: { 'Content-Security-Policy': csp } }) : route.abort();
  });
  const session = await page.context().newCDPSession(page);
  const send = session.send.bind(session);
  const evaluate = expression => page.evaluate(expression);
  async function wait(expression) {
    await evaluate(`new Promise((resolve, reject) => { const end = Date.now() + 5000; function check() { if (${expression}) resolve(); else if (Date.now() > end) reject(new Error('UI timeout: ' + ${JSON.stringify(expression)})); else requestAnimationFrame(check); } check(); })`);
  }
  async function click(label) {
    await page.getByRole('button', { name: label, exact: true }).or(page.getByRole('link', { name: label, exact: true })).click({ timeout: 5000 });
  }
  const field = label => page.locator('label').filter({ hasText: new RegExp(`^${label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`) }).locator('input, select, textarea');
  async function input(label, value) {
    const control = field(label);
    if (await control.evaluate(element => element.tagName === 'SELECT')) await control.selectOption(value);
    else await control.fill(value);
  }
  async function screenshot(name) {
    const image = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    await writeFile(resolve(output, `${name}.png`), Buffer.from(image.data, "base64"));
  }
  const postCount = () => evaluate("window.calls.filter(([, method]) => method === 'POST').length");
  async function navigate(label, mobile) {
    if (mobile && await page.locator('nav').evaluate(nav => nav.hidden)) await click('ナビゲーションを開く');
    await click(label);
  }
  async function exerciseDelegation(width, mobile) {
    await navigate('Permission Sets', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
    const before = await postCount();
    await click('Permission Set を作成');
    await input('名前', 'team-reader');
    await input('説明', 'Read one repository only');
    await input('リソース', 'github:repository:123');
    await input('操作', 'github:contents:read');
    await click('権限を追加');
    assert.equal(await postCount(), before, 'Editing a permission set must not create authority');
    await click('Permission Set を保存');
    await wait("window.delegationState.sets.some(row => row.name === 'team-reader') && !document.querySelector('main form') && !document.querySelector('.authority-screen fieldset').disabled");
    assert.deepEqual(await evaluate('window.lastMutation'), {
      kind: 'set_create', name: 'team-reader', description: 'Read one repository only',
      permissions: [{ provider: 'github', resource: 'github:repository:123', operation: 'github:contents:read' }],
    });
    const setId = await evaluate("window.delegationState.sets.find(row => row.name === 'team-reader').id");
    await navigate('ポリシー', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
    await click('ポリシーを作成');
    await input('名前', 'all-cli-reader');
    await input('Permission Set', setId);
    await input('条件', 'cli');
    await input('ルール', 'Permit');
    assert.equal(await field('CLI セッション').count(), 0);
    assert.equal(await field('有効期限（任意）').inputValue(), '');
    assert.deepEqual(await field('ルール').locator('option').evaluateAll(options => options.map(option => option.value).sort()), ['ApprovalRequest', 'Permit']);
    const beforePolicy = await postCount();
    await screenshot(`policy-create-${width}`);
    await click('作成して承認');
    await wait("window.delegationState.policies.some(row => row.name === 'all-cli-reader') && document.querySelector('main').textContent.includes('期限なし') && !document.querySelector('main form') && !document.querySelector('.authority-screen fieldset').disabled");
    assert.equal(await postCount(), beforePolicy + 1, 'Console creation is the single explicit final approval');
    assert.deepEqual(await evaluate('window.lastMutation'), {
      kind: 'policy_create', name: 'all-cli-reader', description: '', condition: { kind: 'cli' },
      permissionSetId: setId, rule: 'Permit', expiresAt: null, maxGrantDuration: 600,
    });
    assert.equal(await evaluate("document.querySelector('main').textContent.includes('期限なし')"), true);
    await click('ポリシーを作成');
    await input('名前', 'specific-cli-reader');
    await input('Permission Set', setId);
    await input('条件', 'cli-session');
    const sessions = field('CLI セッション');
    assert.deepEqual(await sessions.locator('option').evaluateAll(options => options.filter(option => option.value).map(option => option.value)), ['s'.repeat(43), 't'.repeat(43)]);
    for (const id of ['s'.repeat(43), 't'.repeat(43)]) {
      const label = await sessions.locator(`option[value="${id}"]`).textContent();
      assert.equal(label.includes('ssh-build-host') && label.includes(id), true, 'Same-label CLI sessions must display their exact IDs');
      assert.equal(label.split(' · ').length, 3, 'Session choices must also identify expiration');
    }
    await sessions.selectOption('t'.repeat(43));
    await input('ルール', 'ApprovalRequest');
    await input('最長 Grant 期間（秒）', '300');
    await click('作成して承認');
    await wait("window.delegationState.policies.some(row => row.name === 'specific-cli-reader') && !document.querySelector('main form') && !document.querySelector('.authority-screen fieldset').disabled");
    assert.deepEqual(await evaluate('window.lastMutation.condition'), { kind: 'cli-session', sessionId: 't'.repeat(43) });
    assert.equal(await evaluate('window.lastMutation.expiresAt'), null);
    assert.equal(await evaluate('window.lastMutation.maxGrantDuration'), 300);
    assert.equal(await evaluate('window.lastMutation.rule'), 'ApprovalRequest');
    assert.equal(await evaluate("window.delegationState.policies.filter(row => row.revokedAt === null).length"), 2, 'Independent policies do not replace one another');
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await screenshot(`policies-${width}`);
    const beforeHistory = await postCount();
    await evaluate('window.sameDocument = true');
    await navigate('判断の履歴', mobile);
    await wait("location.pathname === '/requests/history'");
    await evaluate('history.back()');
    await wait("location.pathname === '/policies' && document.querySelector('main h1')?.textContent === 'ポリシー'");
    assert.equal(await evaluate('window.sameDocument'), true);
    assert.equal(await postCount(), beforeHistory, 'History navigation must not replay policy activation');
    await navigate('Permission Sets', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
    await screenshot(`permission-sets-${width}`);
    const referencedSet = page.locator(`article[data-set-id="${setId}"]`);
    assert.equal(await referencedSet.getByRole('button', { name: '廃止する', exact: true }).isDisabled(), true);
    const beforeProposal = await postCount();
    await page.locator('details[data-proposal-id] summary').click();
    assert.equal(await postCount(), beforeProposal, 'Inspecting a CLI proposal must not apply it');
    await click('提案を承認');
    await wait("window.delegationState.sets.some(row => row.name === 'workflow-only') && !window.delegationState.proposals.length");
    assert.deepEqual(await evaluate('window.lastMutation'), { kind: 'proposal_accept', proposalId: 'p'.repeat(43) });
    await navigate('ポリシー', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
    await click('ポリシーを作成');
    await input('Permission Set', await evaluate("window.delegationState.sets.find(row => row.name === 'workflow-only').id"));
    assert.equal(await field('ルール').locator('option[value=Permit]').isDisabled(), true, 'Provider-mandatory operations cannot be pre-approved');
    await click('閉じる');
    for (const status of [400, 409, 503]) {
      await click('ポリシーを作成');
      await input('名前', `failed-${status}`);
      await input('Permission Set', setId);
      await evaluate(`window.mutationStatus = ${status}`);
      const count = await postCount();
      await click('作成して承認');
      await wait(`window.calls.filter(([, method]) => method === 'POST').length === ${count + 1}`);
      await wait(`document.querySelector('[role=status]').textContent.includes(${JSON.stringify(status === 400 ? '入力を確認' : status === 409 ? '競合しました' : '自動再送はしません')})`);
      await evaluate("document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))");
      assert.equal(await postCount(), count + 1, 'Mutation errors must never trigger automatic resubmission');
      assert.equal(await evaluate("window.delegationState.policies.length"), 2);
      if (status === 400) await click('閉じる');
    }
    await evaluate('window.mutationStatus = 0');
    await click('再取得');
    await wait("!document.querySelector('.authority-screen fieldset').disabled");
    for (const name of ['all-cli-reader', 'specific-cli-reader']) {
      const article = page.locator('article[data-policy-id]').filter({ has: page.getByRole('heading', { name, exact: true }) });
      const count = await postCount();
      await article.getByRole('button', { name: '取り消す', exact: true }).click();
      assert.equal(await postCount(), count, 'Revocation requires explicit confirmation');
      await click('確定する');
      await wait(`window.delegationState.policies.find(row => row.name === ${JSON.stringify(name)}).revokedAt !== null`);
    }
    await navigate('Permission Sets', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
    await page.locator(`article[data-set-id="${setId}"]`).getByRole('button', { name: '廃止する', exact: true }).click();
    await click('確定する');
    await wait(`window.delegationState.sets.find(row => row.id === ${JSON.stringify(setId)}).retiredAt !== null`);
    assert.equal(await page.evaluate(() => window.calls.some(([path]) => /\/(admin|presets)(\/|$)/.test(path))), false);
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
    window.delegationStatus = Number(location.hash.split('delegation-status=')[1]) || 200;
    window.permissionsStatus = Number(location.hash.split('permissions-status=')[1]) || 200;
    window.mutationStatus = 0;
    const humanId = 'h'.repeat(43);
    window.delegationState = { humanId, now: 1797854400, sets: [], policies: [], proposals: [{ id: 'p'.repeat(43), sessionId: 's'.repeat(43), expiresAt: 4102444800, change: { kind: 'set_create', name: 'workflow-only', description: '', permissions: [{ provider: 'github', resource: 'github:repository:123', operation: 'github:workflows:write' }] } }], sessions: [
      { id: 's'.repeat(43), label: 'ssh-build-host', expiresAt: 4102444800 },
      { id: 't'.repeat(43), label: 'ssh-build-host', expiresAt: 4102444800 },
    ] };
    let serial = 0;
    window.fetch = async (path, init = {}) => {
      window.calls.push([String(path), init.method ?? 'GET']);
      if (window.expired) return new Response(null, { status: 401 });
      if (path.endsWith('/delegation')) {
        if (init.method !== 'POST') return window.delegationStatus === 200 ? Response.json(window.delegationState) : new Response(null, { status: window.delegationStatus });
        const body = JSON.parse(init.body);
        window.lastMutation = body;
        if (window.mutationStatus) return new Response(null, { status: window.mutationStatus });
        const id = String(++serial).padStart(43, '0');
        const state = window.delegationState;
        if (body.kind === 'set_create') state.sets.push({ id, name: body.name, description: body.description, permissions: body.permissions, createdAt: state.now, retiredAt: null });
        else if (body.kind === 'policy_create') state.policies.push({ id, name: body.name, description: body.description, condition: body.condition, permissionSetId: body.permissionSetId, rule: body.rule, expiresAt: body.expiresAt, maxGrantDuration: body.maxGrantDuration, createdAt: state.now, revokedAt: null });
        else if (body.kind === 'policy_revoke') state.policies.find(row => row.id === body.id).revokedAt = state.now;
        else if (body.kind === 'set_retire') state.sets.find(row => row.id === body.id).retiredAt = state.now;
        else if (body.kind === 'proposal_accept') {
          const proposal = state.proposals.find(row => row.id === body.proposalId);
          if (!proposal) return new Response(null, { status: 409 });
          state.sets.push({ id, name: proposal.change.name, description: proposal.change.description, permissions: proposal.change.permissions, createdAt: state.now, retiredAt: null });
          state.proposals = state.proposals.filter(row => row.id !== body.proposalId);
        }
        else throw new Error('Unexpected delegation mutation: ' + body.kind);
        return Response.json({ id: body.id ?? id }, { status: 201 });
      }
      if (path.endsWith('/permissions')) return window.permissionsStatus !== 200 ? new Response(null, { status: window.permissionsStatus }) : Response.json({ permissions: [
        { name: 'metadata', level: 'read', resource: 'repository', levels: ['read'], mandatory: false },
        { name: 'contents', level: 'read', resource: 'repository', levels: ['read', 'write'], mandatory: false },
        { name: 'contents', level: 'write', resource: 'repository', levels: ['read', 'write'], mandatory: false },
        { name: 'workflows', level: 'write', resource: 'repository', levels: ['write'], mandatory: true },
        { name: 'members', level: 'write', resource: 'organization', levels: ['read', 'write'], mandatory: true },
      ] });
      if (path.endsWith('/session')) return Response.json({ authenticated: true });
      if (path.endsWith('/requests?state=pending')) return Response.json({ requests: [request], nextCursor: null });
      if (path.endsWith('/requests/' + request.content.requestId)) return Response.json(request);
      if (path.includes('/cli-logins/')) return Response.json({ label: 'ssh-build-host', initiatorIp: '192.0.2.1', initiatorCountry: 'JP', createdAt: 1797854400, expiresAt: 4102444800, sessionLifetimeSeconds: 3600 });
      if (path.endsWith('/github/unlink')) { window.linked = false; return Response.json({ expectedUserId: 123, linked: null }); }
      if (path.endsWith('/bindings/unbind')) { window.bound = false; return new Response(null, { status: 204 }); }
      if (path.endsWith('/github')) return Response.json({ expectedUserId: 123, linked: window.linked ? { userId: 123, login: 'octocat', linkedAt: 1797854400 } : null });
      if (path.endsWith('/github/installations')) return Response.json({ installUrl: 'https://github.com/apps/mitomein/installations/new', installations: [{ installationId: 77, accountId: 88, accountLogin: 'example-org', suspended: false, removed: false, binding: window.bound ? { id: 'b'.repeat(43), boundAt: 1797854400 } : null }] });
      if (path.includes('/requests?')) return Response.json({ requests: [], nextCursor: null });
      throw new Error('Unexpected API call: ' + path);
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
  assert.equal(await postCount(), 0);
  await page.goto('about:blank');
  const fallback = await send('Page.addScriptToEvaluateOnNewDocument', { source: 'Object.defineProperty(window, "navigation", { value: undefined })' });
  await page.goto(`${origin}policies`);
  await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
  await evaluate('window.sameDocument = true');
  await click('判断の履歴');
  await page.waitForURL(`${origin}requests/history`);
  await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
  assert.equal(await evaluate('!window.sameDocument'), true);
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
    await navigate('ポリシー', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
    assert.equal(await postCount(), 0);
    await screenshot(`policy-initial-${width}`);
    await exerciseDelegation(width, mobile);
    const postBeforeIntegration = await postCount();
    await navigate('外部連携', mobile);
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
    assert.equal(await postCount(), postBeforeIntegration + 2);
    await navigate('判断の履歴', mobile);
    await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
    await evaluate("window.expired = true");
    await navigate('外部連携', mobile);
    await wait("document.querySelector('main').textContent.includes('未ログイン')");
    assert.equal(await evaluate("document.querySelector('nav').hidden"), true);
    assert.equal(await evaluate("document.querySelector('main').getBoundingClientRect().width > 250"), true);
    results.push({ width, height, status: "passed" });
  }
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
  for (const status of [403, 404, 503]) {
    await page.goto('about:blank');
    await page.goto(`${origin}#delegation-status=${status}`);
    await wait("document.querySelector('main h1')?.textContent === '承認待ちの申請' && window.calls.some(([path]) => path.endsWith('/delegation'))");
    assert.equal(await evaluate("document.querySelector('nav a[aria-label=ポリシー]').hidden"), true);
    await navigate('外部連携', true);
    await wait("document.querySelector('main').textContent.includes('octocat')");
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    results.push({ delegationStatus: status, width: 390, status: "passed" });
  }
  await page.goto('about:blank');
  await page.goto(`${origin}policies#permissions-status=503`);
  await wait("document.querySelector('main').textContent.includes('権限の候補を取得できません')");
  assert.equal(await page.getByRole('heading', { name: 'ポリシー', exact: true }).count(), 1);
  await navigate('Permission Sets', true);
  await wait("location.pathname === '/permission-sets' && document.querySelector('main').textContent.includes('権限の候補を取得できません')");
  await page.reload();
  await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
  assert.equal(await postCount(), 0, 'Discovery failure and direct-route reload never mutate delegation');
  results.push({ permissionsStatus: 503, width: 390, status: 'passed' });
  assert.deepEqual(pageErrors, []);
  await writeFile(resolve(output, "results.json"), JSON.stringify({ browser: await send("Browser.getVersion"), results }, null, 2));
  console.log(JSON.stringify(results));
} finally {
  await browser.close();
}
