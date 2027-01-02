import assert from 'node:assert/strict';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright-core';
import { canonicalJson, hash, type RequestContent } from '../../src/domain/request-content.js';
import { HistoricalActivity } from '../support/historical-activity.js';
import { ManagementStore } from '../../src/store/management.js';
import { hashCredential } from '../../src/store/login.js';
import { splitSql } from '../support/migrations.js';
import { startWorkerd } from '../support/workerd.js';
import { validateAudit } from '../../../console/src/audit/model.js';

const runtime = await startWorkerd(pathToFileURL(resolve('apps/broker/test/e2e/console-audit-worker.ts')), {
  env: { DB: { type: 'd1', id: 'console-audit-browser' } },
});
const browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: 'chrome' });
try {
  const db = await runtime.getD1Database('DB');
  const migrationDirectory = resolve('apps/broker/src/store/migrations');
  const migrations = (await readdir(migrationDirectory)).filter(name => name.endsWith('.sql')).sort();
  const migrate = async (names: string[]) => {
    for (const name of names) await db.batch(splitSql(await readFile(resolve(migrationDirectory, name), 'utf8')).map(sql => db.prepare(sql)));
  };
  await migrate(migrations.slice(0, 21));
  const cookie = 'a'.repeat(43);
  for (const sql of ["INSERT INTO humans VALUES ('human', 'issuer', 'subject')",
    "INSERT INTO human_sessions (id,human_id,kind,expires_at) VALUES ('cli','human','cli',10000)",
    "INSERT INTO workload_sessions (id,human_session_id,public_key,key_thumbprint,signature_algorithm,expires_at) VALUES ('workload','cli','synthetic-public','thumb','ml-dsa-65',10000)"]) await db.prepare(sql).all();
  await db.prepare("INSERT INTO human_sessions (id,human_id,kind,expires_at,token_hash) VALUES ('console','human','console',10000,?)")
    .bind(await hashCredential(cookie)).all();
  const management = new ManagementStore(db);
  const permissions = [
    { provider: 'github' as const, resource: 'github:repository:3', operation: 'github:contents:read' },
    { provider: 'github' as const, resource: 'github:repository:3', operation: 'github:metadata:read' },
  ];
  for (const [index, permission] of permissions.entries()) {
    await management.save(`set-${index}`, 'human', 'console', { kind: 'set_create', name: `Historical set ${index}`, description: '', permissions: [permission] }, 1);
    await db.prepare(`INSERT INTO delegation_actions VALUES (?, 'human', 'console', NULL, ?, 2)`)
      .bind(`policy-${index}`, JSON.stringify({ kind: 'policy_create', name: `Historical policy ${index}`, description: '',
        permissionSetId: `set-${index}`, condition: { kind: 'cli' }, rule: 'ApprovalRequest', expiresAt: null, maxGrantDuration: 300 })).all();
  }
  await migrate(migrations.slice(21));
  const pending = JSON.parse(await readFile(resolve('fixtures/console-api/pending.json'), 'utf8'));
  const store = new HistoricalActivity(db);
  for (const [index, kind] of ['delivered', 'unknown', 'expired', 'rejected', 'denied', 'failed'].entries()) {
    const id = String.fromCharCode(97 + index).repeat(43);
    const content: RequestContent = { ...pending.content, requestId: id, intent: `audit ${kind}`,
      github: { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { contents: 'read', metadata: 'read' } },
      capabilities: permissions.map(({ resource, operation }) => ({ resource, operation })) };
    const contentHash = await hash(canonicalJson(content));
    assert.equal(await store.recordRequest({ id, sessionId: 'workload', contentHash, content: canonicalJson(content), createdAt: 10,
      approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 }), true);
    const decision = { id: `decision-${id}`, requestId: id, reason: kind === 'failed' ? 'effectiveCapabilities' : 'synthetic', evaluatedAt: 11 };
    const references = permissions.map(({ resource, operation }, i) => ({ policyId: `policy-${i}`, capabilities: [{ resource, operation }] }));
    assert.equal(await store.recordDecision(kind === 'failed' ? { ...decision, status: 'failed', outcome: null, policies: [] }
      : kind === 'denied' ? { ...decision, status: 'evaluated', outcome: 'deny', policies: [] }
        : { ...decision, status: 'evaluated', outcome: 'require_approval', policies: [references[0]!, ...references.slice(1)] }), true);
    if (kind === 'rejected') { assert.equal(await store.reject(id, contentHash, 'console', 20), true); continue; }
    if (kind === 'denied' || kind === 'failed') continue;
    assert.equal(await store.approve(id, contentHash, 'console', 20), true);
    const issuanceId = String.fromCharCode(105 + index).repeat(43);
    assert.equal(await store.claim(issuanceId, id, `private-acquisition-${id}`, 'workload', 21), true);
    assert.equal(await store.recordProviderResult(issuanceId, kind === 'unknown' ? 'unknown' : 'issued', kind === 'unknown' ? null : kind === 'expired' ? 27 : 90, 22), true);
    if (kind !== 'unknown') assert.equal(await store.deliver(issuanceId, 'workload', 23), true);
    if (kind === 'delivered') {
      assert.equal(await store.recordRevocation(issuanceId, 'requested', 'recipient', 24, 'workload'), true);
      assert.equal(await store.recordRevocation(issuanceId, 'unknown', 'recipient', 25, 'workload'), true);
    }
  }
  await management.save('revoke-first', 'human', 'console', { kind: 'policy_revoke', id: 'policy-0' }, 26);
  await management.save('replacement', 'human', 'console', { kind: 'policy_create', name: 'CURRENT REPLACEMENT MUST NOT APPEAR', description: '',
    permissionSetId: 'set-0', condition: { kind: 'cli' }, rule: 'ApprovalRequest', expiresAt: null }, 27);
  await db.prepare("UPDATE human_sessions SET revoked_at = 28 WHERE id = 'cli'").all();
  const headers = { Cookie: `__Host-mitomein-session=${cookie}` };
  const traceResponse = await runtime.dispatchFetch(`https://console.test/v1/console/tokens/${'i'.repeat(43)}/audit`, { headers });
  assert.equal(traceResponse.status, 200);
  const trace = validateAudit(await traceResponse.json(), 'i'.repeat(43), 'issuance');
  assert.equal(trace.policies.length, 2);
  assert.deepEqual(trace.policies.map(p => p.id), ['policy-0', 'policy-1']);
  assert.equal(trace.policies[0]!.creation!.sessionId, 'console');
  assert.equal(trace.policies[0]!.revocation!.at, 26);
  assert.equal(trace.issuances[0]!.revocationState, 'unknown');
  assert.equal((await runtime.dispatchFetch(`https://console.test/v1/console/tokens/${'i'.repeat(43)}/audit`)).status, 401);
  const before = (await db.prepare('SELECT count(*) AS n FROM audit_events').all<{ n: number }>()).results[0]!.n;

  const dist = resolve('apps/console/dist');
  const html = await readFile(resolve(dist, 'index.html'), 'utf8');
  const csp = /Content-Security-Policy: (.+)/i.exec(await readFile(resolve(dist, '_headers'), 'utf8'))![1]!;
  const context = await browser.newContext();
  await context.addCookies([{ name: '__Host-mitomein-session', value: cookie, url: 'https://console.test', secure: true, httpOnly: true, sameSite: 'Lax' }]);
  const page = await context.newPage();
  const errors: string[] = []; const calls: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const request = route.request(); const url = new URL(request.url());
    if (url.origin !== 'https://console.test') { errors.push('Unexpected external request'); await route.abort(); return; }
    if (url.pathname.startsWith('/v1/')) {
      calls.push(request.method());
      const response = await runtime.dispatchFetch(request.url(), { method: request.method(), headers: await request.allHeaders(), redirect: 'manual' });
      await route.fulfill({ status: response.status, headers: Object.fromEntries(response.headers), body: Buffer.from(await response.arrayBuffer()) }); return;
    }
    if (url.pathname === '/' || url.pathname === '/tokens') { await route.fulfill({ contentType: 'text/html', body: html, headers: { 'Content-Security-Policy': csp } }); return; }
    const type = url.pathname.endsWith('.js') ? 'text/javascript' : url.pathname.endsWith('.css') ? 'text/css' : url.pathname.endsWith('.svg') ? 'image/svg+xml' : 'application/manifest+json';
    try { await route.fulfill({ contentType: type, body: await readFile(resolve(dist, `.${url.pathname}`)) }); }
    catch { errors.push(`Missing asset: ${url.pathname}`); await route.abort(); }
  });
  const output = resolve('target/console-audit-browser'); await mkdir(output, { recursive: true });
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 900 }); await page.goto('https://console.test/tokens');
    const token = page.locator('main .summary-list > li').filter({ hasText: 'audit delivered' }).first();
    await token.locator(':scope > details > summary').press('Enter');
    await token.getByText('委譲根拠と発行履歴', { exact: true }).press('Enter');
    await token.getByText('当時の評価と判断', { exact: true }).waitFor();
    await token.getByText('対象別の Policy と Permission Set', { exact: true }).press('Enter');
    await token.locator('summary').filter({ hasText: 'Historical policy 0' }).press('Enter');
    await token.getByText('発行・配信・失効結果', { exact: true }).press('Enter');
    assert.equal(await token.getByText('失効結果不明', { exact: true }).isVisible(), true);
    assert.equal(await token.getByText('受領者の自己申告（Broker による Provider 確認ではありません）', { exact: true }).isVisible(), true);
    assert.equal(await token.getByText('Historical policy 1', { exact: true }).isVisible(), true);
    assert.equal(await page.getByText('CURRENT REPLACEMENT MUST NOT APPEAR', { exact: true }).count(), 0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    await page.screenshot({ path: resolve(output, `historical-basis-${width}.png`), fullPage: true });
    await page.getByText('過去の発行・判断の履歴', { exact: true }).press('Enter');
    const history = page.locator('main details').filter({ has: page.locator('summary', { hasText: /^過去の発行・判断の履歴$/ }) }).last();
    const failed = history.locator('li').filter({ hasText: 'f'.repeat(43) }).first();
    await failed.getByText('委譲根拠と発行履歴', { exact: true }).press('Enter');
    await failed.getByText('当時の評価と判断', { exact: true }).press('Enter');
    await failed.getByText('評価失敗（Deny ではありません）', { exact: true }).waitFor();
    const unknown = history.locator('li').filter({ hasText: 'b'.repeat(43) }).first();
    await unknown.getByText('委譲根拠と発行履歴', { exact: true }).press('Enter');
    await unknown.getByText('発行・配信・失効結果', { exact: true }).press('Enter');
    assert.equal(await unknown.getByText(`発行 ID: ${'j'.repeat(43)} · 発行結果不明`, { exact: true }).isVisible(), true);
    const rejected = history.locator('li').filter({ hasText: 'd'.repeat(43) }).first();
    await rejected.getByText('委譲根拠と発行履歴', { exact: true }).press('Enter');
    await rejected.getByText('当時の評価と判断', { exact: true }).press('Enter');
    assert.equal(await rejected.getByText('本人が拒否', { exact: true }).isVisible(), true);
    const denied = history.locator('li').filter({ hasText: 'e'.repeat(43) }).first();
    await denied.getByText('委譲根拠と発行履歴', { exact: true }).press('Enter');
    await denied.getByText('当時の評価と判断', { exact: true }).press('Enter');
    assert.equal(await denied.getByText('Deny（Policy 評価による拒否）', { exact: true }).count() >= 1, true);
    const expired = history.locator('li').filter({ hasText: 'c'.repeat(43) }).first();
    await expired.getByText('委譲根拠と発行履歴', { exact: true }).press('Enter');
    await expired.getByText('発行・配信・失効結果', { exact: true }).press('Enter');
    assert.equal(await expired.getByText(`発行 ID: ${'k'.repeat(43)} · 配信記録あり`, { exact: true }).isVisible(), true);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    await page.screenshot({ path: resolve(output, `past-and-denied-${width}.png`), fullPage: true });
  }
  assert.deepEqual(errors, []);
  assert.equal(calls.every(method => method === 'GET' || method === 'HEAD'), true);
  assert.equal((await db.prepare('SELECT count(*) AS n FROM audit_events').all<{ n: number }>()).results[0]!.n, before);
  await page.context().clearCookies();
  await page.reload(); await page.getByRole('link', { name: 'ログイン', exact: true }).waitFor();
  console.log(JSON.stringify({ result: 'passed', widths: [1280, 390], policies: 2, historicalRequests: 6,
    assertions: ['immutable multiple-policy basis after revocation', 'creation and revocation actors', 'unknown issuance and recipient revocation',
      'expired issuance history', 'Deny vs evaluation failure', 'owner cookie required', 'read-only browser disclosures', 'no horizontal overflow'], output }, null, 2));
} finally { await browser.close(); await runtime.dispose(); }
