// Optional real-browser check with synthetic API responses; no Broker or external services.
import assert from "node:assert/strict";
import { chromium, firefox, webkit } from "playwright-core";
import { application } from "./fixtures.ts";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const engine = process.env.BROWSER ?? 'chromium';
assert.ok(['chromium', 'firefox', 'webkit'].includes(engine), 'BROWSER must be chromium, firefox or webkit');
const output = resolve(`target/console-shell-browser/${engine}`);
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
for (const path of ['/', '/tokens', '/requests', '/requests/history', '/policies', '/permission-sets', '/integrations', '/cli-sessions']) files.set(path, ['text/html; charset=utf-8', Buffer.from(html)]);
// WebKit's route interception cannot fulfill a 302; a same-origin external script models the return.
files.set('/test-login.js', ['text/javascript', Buffer.from(`location.replace(${JSON.stringify(origin)})`)]);
const browserType = { chromium, firefox, webkit }[engine];
const browser = await browserType.launch(engine === 'chromium' ? (process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' }) : {});
try {
  const context = await browser.newContext();
  const page = await context.newPage();
  const externalRequests = [];
  const pageErrors = [];
  page.on('pageerror', error => { pageErrors.push(error.message); console.error(error); });
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin !== new URL(origin).origin) externalRequests.push(url.href);
    if (url.origin === new URL(origin).origin && url.pathname === '/v1/console/login') {
      return route.fulfill({ contentType: 'text/html', body: '<!doctype html><html><head><script src="/test-login.js" defer></script></head><body></body></html>', headers: { 'Content-Security-Policy': csp } });
    }
    const file = url.origin === new URL(origin).origin && files.get(url.pathname);
    return file ? route.fulfill({ contentType: file[0], body: file[1], headers: { 'Content-Security-Policy': csp } }) : route.abort();
  });
  const evaluate = expression => page.evaluate(expression);
  // Start each explicit scenario afresh; ordinary links, history and reload retain synthetic server state.
  async function goto(url) {
    await page.evaluate(() => { try { sessionStorage.clear(); } catch {} });
    await page.goto(url);
  }
  const sameDocumentNavigation = () => evaluate('Boolean(window.navigation)');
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
    await page.screenshot({ path: resolve(output, `${name}.png`), fullPage: true });
  }
  const postCount = () => evaluate("Number(sessionStorage.getItem('posts') ?? 0)");
  async function navigate(label, mobile) {
    if (mobile && await page.locator('nav').evaluate(nav => nav.hidden)) await click('ナビゲーションを開く');
    await page.locator('nav').getByRole('link', { name: label, exact: true }).click({ timeout: 5000 });
  }
  async function exerciseOverview(width, mobile) {
    await navigate('概要', mobile);
    await wait("location.pathname === '/' && document.querySelector('main h1')?.textContent === '概要'");
    await page.locator('main a[href="/tokens"]').waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await page.locator('nav [aria-current=page]').getAttribute('aria-label'), '概要');
    assert.equal(await page.locator('main a[href="/requests"]').count(), 1);
    assert.equal(await page.locator('main a[href="/requests/history"]').count(), 0);
    assert.equal(await page.locator('main a[href="/tokens"]').count(), 1);
    assert.equal(await page.locator('main form, main mitomein-drawer').count(), 0);
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true);
    await screenshot(`home-${width}`);
    const before = await postCount();
    await page.locator('main a[href="/tokens"]').press('Enter');
    await wait("location.pathname === '/tokens' && document.querySelector('main h1')?.textContent === 'トークン'");
    await page.getByText('ソースを確認する', { exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await page.locator('nav [aria-current=page]').getAttribute('aria-label'), 'トークン');
    assert.equal(await page.getByText('ソースを確認する', { exact: true }).count(), 1);
    assert.equal(await page.getByText('失効を確認中の作業', { exact: true }).count(), 1);
    assert.equal(await evaluate("[...document.querySelectorAll('main details')].every(element => !element.open)"), true, 'Token details are initially collapsed');
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true);
    await screenshot(`tokens-${width}`);
    const disclosures = page.locator('main details summary');
    assert.equal(await disclosures.count() >= 2, true, 'Token facts are disclosed per issuance');
    const statuses = await disclosures.allTextContents();
    assert.equal(statuses.some(text => text.includes('有効')), true);
    assert.equal(statuses.some(text => text.includes('要確認')), true, 'Unconfirmed revocation is never presented as confirmed expiry');
    await disclosures.first().focus();
    await disclosures.first().press('Enter');
    assert.equal(await page.locator('main details').first().getAttribute('open') !== null, true);
    assert.equal(await page.locator('main details').first().getByText(request.content.id, { exact: true }).isVisible(), true, 'Token details identify their source request');
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true);
    await screenshot(`token-details-${width}`);
    await disclosures.first().press('Enter');
    const intercepted = await sameDocumentNavigation();
    await evaluate('window.sameDocument = true; history.back()');
    await wait("location.pathname === '/' && document.querySelector('main h1')?.textContent === '概要'");
    await evaluate('history.forward()');
    await wait("location.pathname === '/tokens' && document.querySelector('main h1')?.textContent === 'トークン'");
    if (intercepted) assert.equal(await evaluate('window.sameDocument'), true);
    assert.equal(await postCount(), before, 'Overview, disclosure and history navigation are read-only');
    await page.reload();
    await wait("location.pathname === '/tokens' && document.querySelector('main h1')?.textContent === 'トークン'");
    await page.getByText('ソースを確認する', { exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await postCount(), before, 'Reloading the token route does not submit changes');
    assert.equal(await evaluate("window.calls.some(([path, method]) => method === 'GET' && (path.endsWith('/delegation') || path.endsWith('/permissions')))"), false, 'The token overview does not load authority-management catalogs');
    await page.getByRole('link', { name: 'Mitomein', exact: true }).click();
    await wait("location.pathname === '/' && document.querySelector('main h1')?.textContent === '概要'");
  }
  async function drawerAction(title, action) {
    await page.getByRole('dialog', { name: title, exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    // Form controls are slotted light DOM, not DOM descendants of the shadow-root dialog.
    await page.locator('mitomein-drawer').getByRole('button', { name: action, exact: true }).click({ timeout: 5000 });
  }
  async function exerciseOrganizationUnbind(width) {
    const target = page.locator('main li').filter({ hasText: 'example-org' });
    const retained = page.locator('main li').filter({ hasText: 'retained-org' });
    const before = await postCount();
    const beforeCalls = await evaluate('window.calls.length');
    async function confirmTarget() {
      await target.getByRole('button', { name: '編集', exact: true }).click();
      await drawerAction('組織の連携', '解除');
      await page.getByRole('dialog', { name: '組織連携の解除', exact: true })
        .evaluate(element => Promise.all(element.getAnimations().map(animation => animation.finished)));
      const drawer = page.locator('mitomein-drawer');
      assert.equal(await drawer.getByRole('heading', { name: 'example-org', exact: true }).isVisible(), true);
      for (const id of ['88', '77']) assert.equal(await drawer.getByText(id, { exact: true }).isVisible(), true);
    }
    await confirmTarget();
    assert.equal(await postCount(), before, 'Inspecting the exact organization and installation is read-only');
    await screenshot(`organization-unbind-confirm-${width}`);
    await page.getByRole('dialog', { name: '組織連携の解除', exact: true }).getByRole('button', { name: '閉じる', exact: true }).click();
    assert.equal(await postCount(), before, 'Cancelling organization unlink never sends a mutation');
    assert.equal(await target.isVisible() && await retained.isVisible(), true);
    await confirmTarget();
    await evaluate('window.unbindStatus = 503');
    await drawerAction('組織連携の解除', '解除');
    await page.getByText('取得失敗', { exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await postCount(), before + 1);
    assert.deepEqual(await evaluate('window.lastUnbind'), { bindingId: 'b'.repeat(43) });
    assert.equal(await evaluate('window.bound'), true, 'A failed unlink retains its binding');
    await evaluate("document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))");
    assert.equal(await postCount(), before + 1, 'Failure and restoration never resubmit unlink');
    await screenshot(`organization-unbind-failed-${width}`);
    await evaluate('window.unbindStatus = 0');
    await click('再取得');
    await target.waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await retained.isVisible(), true);
    assert.equal(await postCount(), before + 1, 'Explicit reload only reads current bindings');
    await confirmTarget();
    await drawerAction('組織連携の解除', '解除');
    await retained.waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await target.count(), 0, 'Unlink removes only the selected organization');
    assert.equal(await retained.isVisible(), true, 'Unlink leaves the other organization bound');
    assert.equal(await postCount(), before + 2, 'Only the explicit confirmations send unlink');
    assert.deepEqual(await evaluate('window.lastUnbind'), { bindingId: 'b'.repeat(43) });
    assert.equal(await evaluate(`window.calls.slice(${beforeCalls}).every(([path]) => path.startsWith('/v1/console/'))`), true,
      'Every fetch remains a same-origin Console API call');
    await page.reload();
    await retained.waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await target.count(), 0, 'The unlinked organization remains absent after reload');
    assert.equal(await postCount(), before + 2, 'Reload never replays unlink');
    assert.equal(page.url(), `${origin}integrations`, 'Unlink stays inside the Console without GitHub authorization');
    assert.deepEqual(externalRequests, [], 'No external navigation or request was attempted');
    assert.equal(context.pages().length, 1, 'Unlink never opens an authorization popup');
  }
  async function assertDrawerKeyboard(label) {
    const trigger = typeof label === 'string' ? page.getByRole('button', { name: label, exact: true }) : label;
    const before = await postCount();
    await trigger.focus();
    await trigger.press('Enter');
    const dialog = page.getByRole('dialog');
    await dialog.waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await dialog.evaluate(element => element.matches(':modal') && element.getRootNode() instanceof ShadowRoot), true, 'Creation uses a native modal dialog inside a Shadow DOM component');
    const heading = await dialog.getByRole('heading', { level: 2 }).textContent();
    assert.equal(['Permission Set を作成', 'ポリシーを作成'].includes(heading), true);
    assert.equal(await page.getByRole('dialog', { name: heading, exact: true }).count(), 1, 'The shadow-root heading gives the native dialog an accessible name');
    const focusInside = () => dialog.evaluate(element => {
      let active = document.activeElement;
      while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
      const root = element.getRootNode();
      return element.contains(active) || (root instanceof ShadowRoot && root.host.contains(active));
    });
    assert.equal(await focusInside(), true, 'Opening moves keyboard focus into the drawer, including slotted controls');
    for (const key of ['Shift+Tab', ...Array(12).fill('Tab')]) {
      await page.keyboard.press(key);
      const inside = await focusInside();
      // Native dialogs can hand focus to browser chrome, but never to background page controls.
      const browserChrome = await evaluate('document.activeElement === document.body');
      assert.equal(inside || browserChrome, true, `Tab and Shift+Tab cannot focus background Console controls (${key})`);
    }
    await dialog.evaluate(element => Promise.all(element.getAnimations().map(animation => animation.finished)));
    if (await evaluate('matchMedia("(prefers-reduced-motion: reduce)").matches')) {
      assert.equal(await dialog.evaluate(element => getComputedStyle(element).transitionDuration), '0s', 'Reduced motion disables drawer transitions');
    }
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true, 'The open drawer does not widen the page');
    assert.equal(await dialog.evaluate(element => {
      const bounds = element.getBoundingClientRect();
      return bounds.left >= -1 && bounds.right <= innerWidth + 1 && bounds.top >= -1 && bounds.bottom <= innerHeight + 1 && element.scrollWidth <= element.clientWidth + 1;
    }), true, 'The drawer and its form fit the viewport without horizontal clipping');
    const nameInput = page.locator('mitomein-drawer').getByRole('textbox', { name: '名前', exact: true });
    assert.equal(await nameInput.isVisible(), true, 'The slotted form retains accessible field labels');
    await nameInput.focus();
    assert.equal(await focusInside(), true);
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden', timeout: 5000 });
    assert.equal(await trigger.evaluate(element => element === document.activeElement), true, 'Escape restores focus to the creation button');
    await trigger.press('Enter');
    await dialog.waitFor({ state: 'visible', timeout: 5000 });
    await dialog.getByRole('button', { name: '閉じる', exact: true }).click();
    await dialog.waitFor({ state: 'hidden', timeout: 5000 });
    assert.equal(await trigger.evaluate(element => element === document.activeElement), true, 'The close button restores focus to the creation button');
    assert.equal(await postCount(), before, 'Opening and dismissing creation does not change authority');
  }
  async function exerciseDelegation(width, mobile) {
    await navigate('Permission Sets', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
    assert.equal(await page.locator('main form').count(), 0, 'Permission Set creation is not shown in the overview');
    await assertDrawerKeyboard('Permission Set を作成');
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
    assert.equal(await page.locator('main form').count(), 0, 'Policy creation is not shown in the overview');
    await assertDrawerKeyboard('ポリシーを作成');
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
      permissionSetId: setId, rule: 'Permit', expiresAt: null,
    });
    const createdPolicy = page.locator('article[data-policy-id]').filter({ hasText: 'all-cli-reader' });
    assert.equal(await createdPolicy.locator('details').getAttribute('open'), null, 'New policy facts start collapsed');
    await createdPolicy.locator('details summary').press('Enter');
    assert.equal(await evaluate("document.querySelector('main').textContent.includes('期限なし')"), true);
    await assertDrawerKeyboard(createdPolicy.getByRole('button', { name: '複製', exact: true }));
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
    await click('作成して承認');
    await wait("window.delegationState.policies.some(row => row.name === 'specific-cli-reader') && !document.querySelector('main form') && !document.querySelector('.authority-screen fieldset').disabled");
    assert.deepEqual(await evaluate('window.lastMutation.condition'), { kind: 'cli-session', sessionId: 't'.repeat(43) });
    assert.equal(await evaluate('window.lastMutation.expiresAt'), null);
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
    if (await sameDocumentNavigation()) assert.equal(await evaluate('window.sameDocument'), true);
    assert.equal(await postCount(), beforeHistory, 'History navigation must not replay policy activation');
    await navigate('Permission Sets', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
    await screenshot(`permission-sets-${width}`);
    const referencedSet = page.locator(`article[data-set-id="${setId}"]`);
    assert.equal(await referencedSet.locator('details').getAttribute('open'), null, 'Permission Set facts start collapsed');
    await referencedSet.locator('details summary').press('Enter');
    assert.equal(await referencedSet.getByText('Read one repository only', { exact: true }).isVisible(), true);
    assert.equal(await referencedSet.getByRole('button', { name: '廃止する', exact: true }).isDisabled(), true);
    await assertDrawerKeyboard(referencedSet.getByRole('button', { name: '複製', exact: true }));
    const beforeProposal = await postCount();
    await page.locator('[data-proposal-id]').getByRole('button', { name: '確認する', exact: true }).click();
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
      await wait(`Number(sessionStorage.getItem('posts')) === ${count + 1}`);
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
      if (!await article.locator('details').evaluate(element => element.open)) await article.locator('details summary').press('Enter');
      await article.getByRole('button', { name: '取り消す', exact: true }).click();
      assert.equal(await postCount(), count, 'Revocation requires explicit confirmation');
      await click('確定する');
      await wait(`window.delegationState.policies.find(row => row.name === ${JSON.stringify(name)}).revokedAt !== null`);
    }
    await navigate('Permission Sets', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
    const retiringSet = page.locator(`article[data-set-id="${setId}"]`);
    if (!await retiringSet.locator('details').evaluate(element => element.open)) await retiringSet.locator('details summary').press('Enter');
    await retiringSet.getByRole('button', { name: '廃止する', exact: true }).click();
    await click('確定する');
    await wait(`window.delegationState.sets.find(row => row.id === ${JSON.stringify(setId)}).retiredAt !== null`);
    assert.equal(await page.evaluate(() => window.calls.some(([path]) => /\/(admin|presets)(\/|$)/.test(path))), false);
  }
  await page.bringToFront();
  const request = application({}, { id: 'B'.repeat(43), receivedAt: 1797854300, expiresAt: 1797854700 });
  await page.addInitScript({ content: `
    if (location.origin === ${JSON.stringify(new URL(origin).origin)}) {
    const request = ${JSON.stringify(request)};
    window.calls = [];
    window.expired = location.hash === '#expired=1' || sessionStorage.getItem('login-required') === '1';
    window.linked = true;
    window.bound = true;
    window.unbindStatus = 0;
    window.delegationStatus = Number(location.hash.split('delegation-status=')[1]) || 200;
    window.permissionsStatus = Number(location.hash.split('permissions-status=')[1]) || 200;
    window.mutationStatus = 0;
    window.overviewStatus = Number(location.hash.split('overview-status=')[1]) || 200;
    window.tokensStatus = Number(location.hash.split('tokens-status=')[1]) || 200;
    window.overviewState = { now: 1797854400, requests: [{ id: request.content.id, intent: request.content.declared.intent, state: 'pending', createdAt: 1797854300, approvalExpiresAt: 1797854700 }], tokens: { count: 1, uncertain: 1, nextExpiry: 1797858000 } };
    window.tokensState = { now: 1797854400, tokens: [
      { id: 'i'.repeat(43), requestId: request.content.id, intent: 'ソースを確認する', repositoryIds: [30], permissions: { contents: 'read', metadata: 'read' }, issuedAt: 1797854400, expiresAt: 1797858000, status: 'active' },
      { id: 'j'.repeat(43), requestId: 'C'.repeat(43), intent: '失効を確認中の作業', repositoryIds: [31], permissions: { contents: 'write' }, issuedAt: 1797854400, expiresAt: null, status: 'uncertain' },
    ] };
    if (location.hash === '#empty=1') {
      window.overviewState.requests = [];
      window.overviewState.tokens = { count: 0, uncertain: 0, nextExpiry: null };
      window.tokensState.tokens = [];
    }
    const humanId = 'h'.repeat(43);
    window.delegationState = { humanId, now: 1797854400, sets: [], policies: [], proposals: [{ id: 'p'.repeat(43), sessionId: 's'.repeat(43), expiresAt: 4102444800, change: { kind: 'set_create', name: 'workflow-only', description: '', permissions: [{ provider: 'github', resource: 'github:repository:123', operation: 'github:workflows:write' }] } }], sessions: [
      { id: 's'.repeat(43), label: 'ssh-build-host', expiresAt: 4102444800 },
      { id: 't'.repeat(43), label: 'ssh-build-host', expiresAt: 4102444800 },
    ] };
    const saved = sessionStorage.getItem('server');
    if (saved) {
      const state = JSON.parse(saved);
      window.delegationState = state.delegation;
      window.linked = state.linked;
      window.bound = state.bound;
      Object.assign(request, state.request);
    }
    let serial = Number(sessionStorage.getItem('serial') ?? 0);
    function persist() {
      sessionStorage.setItem('server', JSON.stringify({ delegation: window.delegationState, linked: window.linked, bound: window.bound, request }));
      sessionStorage.setItem('serial', String(serial));
    }
    window.fetch = async (path, init = {}) => {
      window.calls.push([String(path), init.method ?? 'GET']);
      if (init.method === 'POST') sessionStorage.setItem('posts', String(Number(sessionStorage.getItem('posts') ?? 0) + 1));
      if (window.expired) return new Response(null, { status: 401 });
      if (path.endsWith('/delegation')) {
        if (init.method === 'HEAD') return new Response(null, { status: window.delegationStatus });
        if (init.method !== 'POST') return window.delegationStatus === 200 ? Response.json(window.delegationState) : new Response(null, { status: window.delegationStatus });
        const body = JSON.parse(init.body);
        window.lastMutation = body;
        if (window.mutationStatus) return new Response(null, { status: window.mutationStatus });
        const id = String(++serial).padStart(43, '0');
        const state = window.delegationState;
        if (body.kind === 'set_create') state.sets.push({ id, name: body.name, description: body.description, permissions: body.permissions, createdAt: state.now, retiredAt: null });
        else if (body.kind === 'policy_create') state.policies.push({ id, name: body.name, description: body.description, condition: body.condition, permissionSetId: body.permissionSetId, rule: body.rule, expiresAt: body.expiresAt, createdAt: state.now, revokedAt: null });
        else if (body.kind === 'policy_revoke') state.policies.find(row => row.id === body.id).revokedAt = state.now;
        else if (body.kind === 'set_retire') state.sets.find(row => row.id === body.id).retiredAt = state.now;
        else if (body.kind === 'proposal_accept') {
          const proposal = state.proposals.find(row => row.id === body.proposalId);
          if (!proposal) return new Response(null, { status: 409 });
          state.sets.push({ id, name: proposal.change.name, description: proposal.change.description, permissions: proposal.change.permissions, createdAt: state.now, retiredAt: null });
          state.proposals = state.proposals.filter(row => row.id !== body.proposalId);
        }
        else throw new Error('Unexpected delegation mutation: ' + body.kind);
        persist();
        return Response.json({ id: body.id ?? id }, { status: 201 });
      }
      if (path.endsWith('/permissions')) return window.permissionsStatus !== 200 ? new Response(null, { status: window.permissionsStatus }) : Response.json({ permissions: [
        { name: 'metadata', level: 'read', resource: 'repository', levels: ['read'], mandatory: false },
        { name: 'contents', level: 'read', resource: 'repository', levels: ['read', 'write'], mandatory: false },
        { name: 'contents', level: 'write', resource: 'repository', levels: ['read', 'write'], mandatory: false },
        { name: 'workflows', level: 'write', resource: 'repository', levels: ['write'], mandatory: true },
        { name: 'members', level: 'write', resource: 'organization', levels: ['read', 'write'], mandatory: true },
      ] });
      if (path.endsWith('/overview')) return window.overviewStatus === 200 ? Response.json(window.overviewState) : new Response(null, { status: window.overviewStatus });
      if (path.endsWith('/tokens')) return window.tokensStatus === 200 ? Response.json(window.tokensState) : new Response(null, { status: window.tokensStatus });
      if (path.endsWith('/session')) return Response.json({ authenticated: true });
      if (path.endsWith('/requests/' + request.content.id + '/decision')) {
        window.lastDecision = JSON.parse(init.body);
        if (window.lastDecision.reviewHash !== request.reviewHash) return Response.json({ reason: 'review_changed' }, { status: 409 });
        request.state = window.lastDecision.action === 'approve' ? 'approved' : 'rejected';
        request.decision = { outcome: request.state, sessionId: 'console-1', at: 1797854400, withdrawn: null };
        persist();
        return Response.json({ id: request.content.id, outcome: request.state, decidedAt: request.decision.at });
      }
      if (path.endsWith('/requests')) return Response.json({ now: 1797854400, applications: request.state === 'pending' ? [request] : [] });
      if (path.endsWith('/requests/history')) return Response.json({ now: 1797854400, applications: [request], next: null });
      if (path.endsWith('/requests/' + request.content.id)) return Response.json({ now: 1797854400, application: request });
      if (path.includes('/cli-logins/')) return Response.json({ label: 'ssh-build-host', initiatorIp: '192.0.2.1', initiatorCountry: 'JP', createdAt: 1797854400, expiresAt: 4102444800, sessionLifetimeSeconds: 3600 });
      if (path.endsWith('/github/unlink')) { window.linked = false; persist(); return Response.json({ expectedUserId: 123, linked: null }); }
      if (path.endsWith('/bindings/unbind')) {
        window.lastUnbind = JSON.parse(init.body);
        if (window.lastUnbind.bindingId !== 'b'.repeat(43)) return new Response(null, { status: 409 });
        if (window.unbindStatus) return new Response(null, { status: window.unbindStatus });
        window.bound = false; persist(); return new Response(null, { status: 204 });
      }
      if (path.endsWith('/github')) return Response.json({ expectedUserId: 123, linked: window.linked ? { userId: 123, login: 'octocat', linkedAt: 1797854400 } : null });
      if (path.endsWith('/github/installations')) return Response.json({ installUrl: 'https://github.com/apps/mitomein/installations/new', installations: [
        { installationId: 77, accountId: 88, accountLogin: 'example-org', suspended: false, removed: false, binding: window.bound ? { id: 'b'.repeat(43), boundAt: 1797854400 } : null },
        { installationId: 78, accountId: 89, accountLogin: 'retained-org', suspended: false, removed: false, binding: { id: 'c'.repeat(43), boundAt: 1797854400 } },
      ] });
      throw new Error('Unexpected API call: ' + path);
    };
    }
  ` });
  const results = [];
  await goto(origin);
  const nativeNavigation = await sameDocumentNavigation();
  await wait("location.pathname === '/' && document.querySelector('main h1')?.textContent === '概要'");
  await page.locator('main a[href="/tokens"]').waitFor({ state: 'visible', timeout: 5000 });
  assert.equal(await evaluate("window.calls.some(([path, method]) => method === 'GET' && (path.endsWith('/delegation') || path.endsWith('/permissions')))"), false, 'The home overview only probes management availability without loading catalogs');
  assert.equal(await page.getByRole('heading', { name: '承認申請', exact: true }).count(), 1);
  assert.equal(await page.getByRole('heading', { name: 'トークン', exact: true }).count(), 1);
  assert.equal(await page.locator('main a[href="/requests"]').count(), 1);
  assert.equal(await page.locator('main a[href="/requests/history"]').count(), 0);
  assert.equal(await page.locator('main a[href="/tokens"]').count(), 1);
  assert.equal(await page.locator('main a[href^="/#request="]').count(), 1);
  const detail = page.locator(`main a[href="/#request=${request.content.id}"]`);
  assert.equal(await detail.getAttribute('href'), `/#request=${request.content.id}`);
  await detail.press('Enter');
  await wait("location.pathname === '/requests' && !location.hash && document.querySelector('main h1')?.textContent === '申請の確認'");
  assert.equal(await evaluate('document.activeElement.id'), 'console-content');
  for (const fact of [request.content.verified.principal, request.content.requests[0].permission.resource, request.content.declared.intent]) assert.equal(await page.getByText(fact, { exact: true }).isVisible(), true, 'Safety-critical approval facts stay visible at decision time');
  await click('承認待ち');
  await wait("document.querySelector('main h1')?.textContent === '承認待ちの申請'");
  await goto(`${origin}requests/history`);
  await page.reload();
  await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
  await evaluate('window.sameDocument = true');
  await click('外部連携');
  await wait("location.pathname === '/integrations' && document.querySelector('main').textContent.includes('octocat')");
  await evaluate('history.back()');
  await wait("location.pathname === '/requests/history' && document.querySelector('main h1')?.textContent === '判断の履歴'");
  await evaluate('history.forward()');
  await wait("location.pathname === '/integrations' && document.querySelector('main').textContent.includes('octocat')");
  if (nativeNavigation) assert.equal(await evaluate('window.sameDocument'), true);
  assert.equal(await postCount(), 0);
  await goto('about:blank');
  await page.addInitScript({ content: 'if (location.origin === "https://console.test" && sessionStorage.getItem("disable-navigation")) Object.defineProperty(window, "navigation", { value: undefined })' });
  await page.goto(origin);
  await evaluate('sessionStorage.setItem("disable-navigation", "1")');
  await page.goto(`${origin}policies`);
  await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
  assert.equal(await sameDocumentNavigation(), false);
  await evaluate('window.sameDocument = true');
  await click('判断の履歴');
  await page.waitForURL(`${origin}requests/history`);
  await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
  assert.equal(await evaluate('!window.sameDocument'), true);
  await evaluate('sessionStorage.removeItem("disable-navigation")');
  for (const [width, height] of [[1365, 900], [390, 844], [320, 700]]) {
    const mobile = width <= 640;
    await page.setViewportSize({ width, height });
    await page.emulateMedia({ reducedMotion: width === 320 ? 'reduce' : 'no-preference' });
    await goto('about:blank');
    await goto(`${origin}#cli-login=${"A".repeat(43)}`);
    await wait("document.querySelector('input') && document.querySelector('header img').naturalWidth > 0");
    assert.equal(await evaluate("document.querySelectorAll('h1').length"), 1);
    assert.equal(await evaluate("document.querySelector('nav').hidden"), mobile);
    assert.equal(await evaluate("window.calls.some(([path]) => path.includes('/requests'))"), false);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await evaluate("document.querySelector('input').value = 'ABCD-1234'; window.approval = document.querySelector('article')");
    const callsAtLogin = await evaluate('window.calls.length');
    await screenshot(`cli-${width}`);
    await click(mobile ? "ナビゲーションを開く" : "サイドバーを折りたたむ");
    assert.equal(await evaluate("document.querySelector('input').value"), "ABCD-1234");
    if (mobile) {
      assert.equal(await evaluate("document.querySelector('main').inert"), true);
      await screenshot(`navigation-${width}`);
      await page.keyboard.press('Escape');
      assert.equal(await evaluate("document.activeElement.getAttribute('aria-controls')"), "console-navigation");
      assert.equal(await evaluate("document.querySelector('nav').hidden"), true);
      await page.keyboard.press('Enter');
      await wait("!document.querySelector('nav').hidden");
      await page.keyboard.press('Escape');
    } else {
      assert.equal(await evaluate("getComputedStyle(document.querySelector('.nav-label')).display"), "none");
      await screenshot(`navigation-${width}`);
    }
    await evaluate("document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new Event('blur')); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))");
    assert.equal(await evaluate("document.querySelector('article') === window.approval && document.querySelector('input').value === 'ABCD-1234'"), true);
    assert.equal(await evaluate("window.calls.length"), callsAtLogin);
    await navigate('ポリシー', mobile);
    await wait("document.querySelector('main h1')?.textContent === 'ポリシー'");
    assert.equal(await postCount(), 0);
    await screenshot(`policy-initial-${width}`);
    await exerciseDelegation(width, mobile);
    await exerciseOverview(width, mobile);
    const postBeforeIntegration = await postCount();
    await navigate('外部連携', mobile);
    await wait("document.querySelector('main').textContent.includes('octocat')");
    assert.equal(await evaluate("document.querySelector('main').textContent.includes('CLI ログインの確認')"), false);
    assert.equal(await evaluate("document.querySelector('nav [aria-current=page]').getAttribute('aria-label')"), "外部連携");
    assert.equal(await evaluate("[...document.querySelectorAll('details')].every(d => !d.open)"), true);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    await screenshot(`integrations-${width}`);
    await exerciseOrganizationUnbind(width);
    await page.locator('main article').filter({ hasText: 'octocat' }).getByRole('button', { name: '編集', exact: true }).click();
    await drawerAction('GitHub アカウント', '解除');
    assert.equal(await postCount(), postBeforeIntegration + 2, 'Opening identity unlink confirmation does not mutate the account');
    await drawerAction('GitHub 連携の解除', '解除');
    await wait("document.querySelector('main').textContent.includes('未連携')");
    assert.equal(await postCount(), postBeforeIntegration + 3);
    await navigate('判断の履歴', mobile);
    await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
    await evaluate('history.back()');
    await wait("location.pathname === '/integrations' && document.querySelector('main h1')?.textContent === 'GitHub'");
    await evaluate('history.forward()');
    await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
    assert.equal(await postCount(), postBeforeIntegration + 3, 'History never replays integration changes');
    await evaluate("window.expired = true");
    await navigate('外部連携', mobile);
    await wait("document.querySelector('main').textContent.includes('未ログイン')");
    assert.equal(await evaluate("document.querySelector('nav').hidden"), true);
    const login = page.getByRole('link', { name: 'ログイン', exact: true });
    const box = await login.boundingBox();
    assert.ok(box.width >= 44 && box.height >= 44);
    assert.ok(Math.abs(box.x + box.width / 2 - width / 2) <= 1);
    assert.ok(Math.abs(box.y + box.height / 2 - height / 2) <= 1);
    await screenshot(`login-${width}`);
    const brand = page.getByRole('link', { name: 'Mitomein', exact: true });
    if (mobile) await brand.locator('img').click();
    else await brand.press('Enter');
    await wait("location.pathname === '/' && document.querySelector('main h1')?.textContent === '概要'");
    results.push({ width, height, reducedMotion: width === 320, organizationUnbind: { cancelled: true, failure: 503, explicitReload: true, otherBindingRetained: true, externalRequests: 0 }, status: "passed" });
  }
  await page.setViewportSize({ width: 390, height: 844 });
  for (const status of [403, 404, 503]) {
    await goto('about:blank');
    await goto(`${origin}#delegation-status=${status}`);
    await wait("document.querySelector('main h1')?.textContent === '概要' && window.calls.some(([path]) => path.endsWith('/delegation'))");
    assert.equal(await evaluate("document.querySelector('nav a[aria-label=ポリシー]').hidden"), true);
    await navigate('外部連携', true);
    await wait("document.querySelector('main').textContent.includes('octocat')");
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true);
    results.push({ delegationStatus: status, width: 390, status: "passed" });
  }
  await goto('about:blank');
  await goto(`${origin}policies#permissions-status=503`);
  await wait("document.querySelector('main').textContent.includes('権限の候補を取得できません')");
  assert.equal(await page.getByRole('heading', { name: 'ポリシー', exact: true }).count(), 1);
  await navigate('Permission Sets', true);
  await wait("location.pathname === '/permission-sets' && document.querySelector('main').textContent.includes('権限の候補を取得できません')");
  await page.reload();
  await wait("document.querySelector('main h1')?.textContent === 'Permission Sets'");
  assert.equal(await postCount(), 0, 'Discovery failure and direct-route reload never mutate delegation');
  results.push({ permissionsStatus: 503, width: 390, status: 'passed' });
  for (const [path, state, readyText] of [['', 'overview', request.content.declared.intent], ['tokens', 'tokens', 'ソースを確認する']]) {
    await goto('about:blank');
    await goto(`${origin}${path}#${state}-status=503`);
    await page.getByText('取得できませんでした', { exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await page.getByText(readyText, { exact: true }).count(), 0, 'A failed read does not manufacture a successful overview');
    const calls = await evaluate('window.calls.length');
    await evaluate("document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))");
    assert.equal(await evaluate('window.calls.length'), calls, 'Visibility and cache restoration do not implicitly retry failed reads');
    await evaluate(`window.${state}Status = 200`);
    await click('再取得');
    await page.getByText(readyText, { exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await postCount(), 0, 'Read failure and explicit retry never create authority');
    await goto('about:blank');
    await goto(`${origin}${path}#empty=1`);
    await wait(`document.querySelector('main h1')?.textContent === ${JSON.stringify(path ? 'トークン' : '概要')}`);
    await page.getByText(path ? '該当するトークンはありません' : '承認待ちはありません', { exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await page.getByText(readyText, { exact: true }).count(), 0);
    assert.deepEqual(await page.locator('main details > summary').allTextContents(), path ? ['過去の発行・判断の履歴'] : [], 'Empty inventories have no fabricated rows; historical disclosure is independent');
    assert.equal(await page.locator('main details[open]').count(), 0);
    assert.equal(await evaluate("window.calls.some(([path]) => path.endsWith('/audit'))"), false, 'Collapsed history does not fetch implicitly');
    assert.equal(await postCount(), 0);
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true);
    await screenshot(`${state}-empty-390`);
    results.push({ route: `/${path}`, readFailure: 503, retry: 'passed', empty: 'passed' });
  }
  for (const path of ['', 'tokens']) {
    await goto('about:blank');
    await goto(`${origin}${path}#expired=1`);
    await wait("document.querySelector('main').textContent.includes('未ログイン')");
    assert.equal(await evaluate("document.querySelector('nav').hidden"), true, 'Unauthenticated direct routes hide Console navigation');
    assert.equal(await page.getByText('ソースを確認する', { exact: true }).count(), 0);
    assert.equal(await page.locator('main a[href^="/#request="]').count(), 0);
    assert.equal(await postCount(), 0, 'Unauthenticated routes never submit authority changes');
    results.push({ route: `/${path}`, authenticated: false, status: 'passed' });
  }
  await page.emulateMedia({ reducedMotion: 'no-preference' });
  for (const action of ['approve', 'reject']) {
    await goto(`${origin}#request=${request.content.id}`);
    await page.getByRole('button', { name: 'この申請を承認', exact: true }).waitFor({ state: 'visible' });
    const before = await postCount();
    await click(action === 'approve' ? 'この申請を承認' : '拒否');
    await page.getByText('記録しました。', { exact: true }).waitFor({ state: 'visible' });
    assert.deepEqual(await evaluate('window.lastDecision'), { action, reviewHash: request.reviewHash });
    assert.equal(await postCount(), before + 1);
    assert.equal(await page.getByRole('button', { name: 'この申請を承認', exact: true }).count(), 0);
    await navigate('判断の履歴', true);
    await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
    await evaluate('history.back()');
    await wait("document.querySelector('main h1')?.textContent === '承認待ちの申請'");
    await evaluate('history.forward()');
    await wait("document.querySelector('main h1')?.textContent === '判断の履歴'");
    await evaluate("document.dispatchEvent(new Event('visibilitychange')); window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))");
    assert.equal(await postCount(), before + 1, 'History and restoration never replay a request decision');
    results.push({ decision: action, historyReplay: false, status: 'passed' });
  }
  for (const locator of [`#request=${request.content.id}`, `#cli-login=${'A'.repeat(43)}`]) {
    await goto(origin);
    await evaluate('sessionStorage.setItem("login-required", "1")');
    await page.goto('about:blank');
    await page.goto(origin + locator);
    await page.getByRole('link', { name: 'ログイン', exact: true }).waitFor({ state: 'visible' });
    // Model successful authentication locally; the redirected Console consumes its saved locator once.
    await evaluate('sessionStorage.removeItem("login-required")');
    await page.getByRole('link', { name: 'ログイン', exact: true }).click();
    await page.getByRole('heading', { name: locator.startsWith('#request=') ? '申請の確認' : 'CLI ログインの確認', exact: true }).waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await evaluate('sessionStorage.getItem("mitomein.console.return-fragment")'), null);
    assert.equal(await postCount(), 0, 'Authentication return never submits a decision');
    await page.reload();
    await wait("document.querySelector('main h1')?.textContent === '承認待ちの申請'");
    assert.equal(await postCount(), 0, 'The consumed authentication locator is not replayed on reload');
    results.push({ loginReturn: locator.split('=')[0], consumedOnce: true, status: 'passed' });
  }
  assert.deepEqual(pageErrors, []);
  assert.deepEqual(externalRequests, []);
  await writeFile(resolve(output, "results.json"), JSON.stringify({ engine, browser: browser.version(), navigationApi: nativeNavigation, externalRequests, userAgent: await evaluate('navigator.userAgent'), results }, null, 2));
  console.log(JSON.stringify(results));
} finally {
  await browser.close();
}
