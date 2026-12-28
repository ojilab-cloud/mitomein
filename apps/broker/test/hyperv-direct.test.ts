import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Response as MiniflareResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { canonicalJson } from '../src/domain/request-content.js';
import { prepareGithubDaDirectExchange } from '../src/github/da-scope.js';
import { hypervRequestTrial } from '../src/http/hyperv-request.js';
import { createSigner } from './support/signer.js';
import { fakeGithub } from './support/fake-github.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { applyD1Migrations, splitSql } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

const now = 1_800_000_000;
const scope = { installationId: 17, organizationId: 29, repositoryIds: [31], permissions: { contents: 'read' as const, metadata: 'read' as const } };
const permissions = ['contents', 'metadata'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` }));

it('issues only explicitly permitted registered-VM read IATs with real workerd/D1, and serializes withdrawal and one-time issuance', async () => {
  const guest = await createSigner(), other = await createSigner();
  const host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const fake = fakeGithub({ installationId: 17, body: { repository_ids: [31], permissions: scope.permissions } }, now, 'synthetic-client', 29);
  let minted = 0, revoked = 0;
  let mode: 'normal' | 'unknown' | 'scope' | 'owner' | 'expiry' = 'normal';
  let onMint: (() => Promise<void>) | undefined;
  let onResolved: (() => Promise<void>) | undefined;
  const runtime = await startWorkerd(new URL('./hyperv-direct-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'isolated-hyperv-direct' }, APP_PEM: { type: 'text', value: fake.pem } },
    outboundService: { type: 'fetcher', async handler(request) {
      if (new URL(request.url).origin !== 'https://api.github.com') throw new Error('External access forbidden');
      const path = new URL(request.url).pathname;
      const body = request.method === 'POST' ? await request.text() : null;
      const init = { method: request.method, headers: Object.fromEntries(request.headers), body, redirect: 'manual' as const };
      if (path === '/app/installations/17' && request.method === 'GET') return MiniflareResponse.json({ id: 17,
        account: { id: 29, type: 'Organization' }, suspended_at: null, permissions: { contents: 'read', metadata: 'read', members: 'read' } });
      const parsed = body === null ? null : JSON.parse(body) as { permissions: { members?: string }; repository_ids: number[] };
      const isProbe = parsed?.permissions.members === 'read';
      const isProbeDelete = request.method === 'DELETE' && request.headers.get('authorization') !== `Bearer ${fake.token}`;
      if (isProbe || isProbeDelete || request.method === 'GET') {
        const response = githubOwnerResponse(request.url, init, { installationId: 17, organizationId: mode === 'owner' ? 30 : 29,
          repositoryIds: [31], userId: 7 });
        if (!response) throw new Error('Unexpected owner probe');
        if (path.includes('/memberships/') && onResolved) { const action = onResolved; onResolved = undefined; await action(); }
        return new MiniflareResponse(response.status === 204 ? null : await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
      }
      if (request.method === 'POST') {
        minted++;
        if (onMint) { const action = onMint; onMint = undefined; await action(); }
        if (mode === 'unknown') return new MiniflareResponse(null, { status: 503 });
      } else if (request.method === 'DELETE') revoked++;
      const response = await fake.fetch(request.url, init);
      if (request.method === 'POST' && mode !== 'normal') {
        const value = await response.json() as { repositories: { id: number }[]; expires_at: string };
        if (mode === 'scope') value.repositories = [{ id: 32 }];
        if (mode === 'expiry') value.expires_at = new Date((now + 7200) * 1000).toISOString().replace('.000Z', 'Z');
        return MiniflareResponse.json(value, { status: 201 });
      }
      return new MiniflareResponse(response.status === 204 ? null : await response.text(), { status: response.status, headers: Object.fromEntries(response.headers) });
    } },
  });
  let permit = 'permit-1', serial = 0;
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    const schema = await readFile(new URL('./support/hyperv-direct-schema.sql', import.meta.url), 'utf8');
    await db.batch(splitSql(schema).map(sql => db.prepare(sql)));
    await db.batch([
      db.prepare("INSERT INTO humans VALUES ('owner', 'issuer', 'subject')"),
      db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, ?, NULL)")
        .bind(base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', host.publicKey))), now - 2),
      db.prepare("INSERT INTO hyperv_guests VALUES ('guest', 'host', 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
        .bind(JSON.stringify(guest.publicJwk), guest.keyId, now - 2),
      db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', 1)"),
      db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('binding', 17, 29, 'owner', 'fixture', 1)"),
    ]);
    const command = async (path: string, id = permit) => (await runtime.dispatchFetch('https://broker.example/test/' + path,
      { method: 'POST', body: JSON.stringify(id) })).json();
    const confirm = async () => { permit = `permit-${++serial}`; expect(await command('confirm')).toBe(true); };
    const operation = () => ({ context: { request: `request-${++serial}`, delegator: { kind: 'human', id: 'owner' },
      delegatee: 'workload', recipient: 'workload', useMode: 'direct' }, permissions, ttl: 20, redelegates: false, parentId: null, approvalId: null });
    const signed = async (changes: object = {}, scenario?: string, signer = guest, attestedAt = now) => {
      const challenge = `challenge-${++serial}`;
      const document = { purpose: hypervRequestTrial.purpose, host: 'host', guest: 'guest', challenge, operation: operation(), ...changes };
      const body = canonicalJson(document), url = 'https://broker.example' + hypervRequestTrial.path;
      const request = await signer.sign(now, { method: 'POST', url, body, nonce: `nonce-${serial}` });
      const payload = new TextEncoder().encode(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
        createHash('sha256').update(body).digest('base64url'), challenge, 'vm-1', 'run-1', 'workload', guest.keyId, attestedAt, attestedAt + 300]));
      request.headers.set('x-trial-host-payload', base64urlEncode(payload));
      request.headers.set('x-trial-host-signature', base64urlEncode(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload))));
      request.headers.set('x-test-permit', permit);
      request.headers.set('x-test-challenge-permit', permit);
      request.headers.set('x-test-challenge-guest', 'guest');
      request.headers.set('x-test-challenge', challenge);
      if (scenario) request.headers.set('x-test-environment', scenario);
      return request;
    };
    const send = async (request: Pick<Request, 'url' | 'headers' | 'arrayBuffer'>) => (await runtime.dispatchFetch(request.url, { method: 'POST',
      headers: Object.fromEntries(request.headers), body: await request.arrayBuffer(), redirect: 'manual' })).json() as Promise<{ status: string; token?: string; expiresAt?: number }>;
    // Registration and linked GitHub authority do not confer VM permission.
    expect((await send(await signed())).status).toBe('rejected');
    expect(minted).toBe(0);
    // A future authorization must be cancellable before its first usable second.
    expect(await command('confirm', 'scheduled')).toBe(true);
    expect(await command('withdraw', 'scheduled')).toBe(true);
    expect(await db.prepare("SELECT id FROM hyperv_direct_live WHERE id = 'scheduled'").first()).toBeNull();
    await confirm();
    const success = await send(await signed());
    expect(success).toMatchObject({ status: 'delivered', token: fake.token, expiresAt: now + 3600 });
    const first = await db.prepare('SELECT * FROM hyperv_direct_issuances').first<{ valid_until: number; authority_reference: string }>();
    expect(first?.valid_until).toBe(now + 20); // The IAT is intentionally not bounded by this authorization deadline.
    // The authenticated challenge fixes the permit. An unsigned client
    // selector cannot move the same repository request to another installation.
    await db.prepare(`INSERT INTO hyperv_direct_permits
      (id, human_id, host_id, guest_id, organization_id, installation_id, repository_id,
        valid_from, valid_until, max_ttl, authority_reference)
      SELECT 'foreign-permit', human_id, host_id, guest_id, 30, 18, repository_id,
        valid_from, valid_until, max_ttl, 'other-explicit-fixture' FROM hyperv_direct_permits WHERE id = ?`).bind(permit).run();
    const substituted = await signed();
    substituted.headers.set('x-test-permit', 'foreign-permit');
    expect((await send(substituted)).status).toBe('delivered');
    const duplicate = await signed();
    const beforeConcurrent = minted;
    const concurrent = await Promise.all(Array.from({ length: 8 }, () => send(duplicate.clone())));
    expect(concurrent.filter(r => r.status === 'delivered')).toHaveLength(1);
    expect(minted - beforeConcurrent).toBe(1);
    const beforeInvalid = minted;
    for (const changes of [
      { guest: 'old-guest' }, { host: 'other-host' },
      { operation: { ...operation(), permissions: [{ resource: 'github:repository:32', operation: 'github:contents:read' }] } },
      { operation: { ...operation(), permissions: [...permissions, { resource: 'github:repository:31', operation: 'github:contents:write' }] } },
      { operation: { ...operation(), context: { ...operation().context, recipient: 'other' } } },
      { operation: { ...operation(), redelegates: true } },
    ]) expect((await send(await signed(changes))).status).toBe('rejected');
    expect((await send(await signed({}, undefined, other))).status).toBe('rejected');
    expect((await send(await signed({}, 'refresh-attestation', guest, now - 300))).status).toBe('rejected');
    for (const scenario of ['uv-expired', 'run-mismatch', 'login-mismatch', 'stopped', 'signature-expiry-before-claim', 'challenge-expiry-before-claim']) {
      expect((await send(await signed({}, scenario))).status).toBe('rejected');
    }
    mode = 'owner';
    expect((await send(await signed())).status).toBe('rejected');
    expect(minted).toBe(beforeInvalid);
    mode = 'normal';

    // The read of the permit precedes this independently committed withdrawal.
    // claim must not rely on that snapshot.
    onResolved = async () => { expect(await command('withdraw')).toBe(true); };
    const beforePreClaim = minted;
    expect((await send(await signed())).status).toBe('rejected');
    expect(minted).toBe(beforePreClaim);
    await confirm();
    onMint = async () => { expect(await command('withdraw')).toBe(true); };
    const beforeRevoke = revoked;
    expect((await send(await signed())).status).toBe('withheld');
    expect(revoked).toBe(beforeRevoke + 1);
    await confirm();
    // Provider-result ambiguity consumes the signed operation permanently.
    mode = 'unknown';
    const uncertain = await signed();
    expect((await send(uncertain.clone())).status).toBe('unknown');
    const afterUnknown = minted;
    mode = 'normal';
    expect((await send(uncertain)).status).not.toBe('delivered');
    expect(minted).toBe(afterUnknown);
    for (const mismatch of ['scope', 'expiry'] as const) {
      mode = mismatch;
      const before = revoked;
      expect((await send(await signed())).status).toBe('withheld');
      expect(revoked).toBe(before + 1);
    }
    mode = 'normal';
    for (const scenario of ['stop-during-provider', 'expiry-during-provider', 'signature-expiry-during-provider', 'challenge-expiry-during-provider']) {
      const before = revoked;
      expect((await send(await signed({ operation: { ...operation(), ttl: 120 } }, scenario))).status).toBe('withheld');
      expect(revoked).toBe(before + 1);
    }
    // GitHub unbind and rebind with a new ID cannot retarget a pending issuance.
    onMint = async () => {
      await db.prepare("UPDATE github_installation_bindings SET unbound_by = 'owner', unbound_at = ? WHERE id = 'binding'").bind(now).run();
      await db.prepare("INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES ('binding-new', 17, 29, 'owner', 'new-confirmation', ?)").bind(now).run();
    };
    expect((await send(await signed())).status).toBe('withheld');
    // Unlink/relink does not turn a previous identity observation into a lease.
    onMint = async () => {
      await db.batch([
        db.prepare("UPDATE github_accounts SET linked_github_user_id = NULL, linked_login = NULL, linked_at = NULL WHERE human_id = 'owner'"),
        db.prepare("UPDATE github_accounts SET linked_github_user_id = 7, linked_login = 'new-link', linked_at = ? WHERE human_id = 'owner'").bind(now),
      ]);
    };
    expect((await send(await signed())).status).toBe('withheld');
    // Registration removal also wins against delivery after a confirmed claim.
    onMint = async () => { await db.prepare("UPDATE hyperv_guests SET revoked_at = ? WHERE id = 'guest'").bind(now).run(); };
    expect((await send(await signed())).status).toBe('withheld');
    expect((await send(await signed())).status).toBe('rejected');
    // Re-registering the same VM/key does not revive the old exact-ID permit.
    await db.prepare("INSERT INTO hyperv_guests VALUES ('guest-new', 'host', 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
      .bind(JSON.stringify(guest.publicJwk), guest.keyId, now).run();
    expect((await send(await signed({ guest: 'guest-new' }))).status).toBe('rejected');
    // A separate explicit permission for the new registration can work, but
    // revoking its parent host during issuance still blocks delivery.
    permit = 'permit-reregistered';
    expect(await command('confirm')).toBe(true);
    const newGuestRequest = async () => {
      const r = await signed({ guest: 'guest-new' });
      r.headers.set('x-test-challenge-guest', 'guest-new');
      return r;
    };
    expect((await send(await newGuestRequest())).status).toBe('delivered');
    onMint = async () => { await db.prepare("UPDATE hyperv_hosts SET revoked_at = ? WHERE id = 'host'").bind(now).run(); };
    expect((await send(await newGuestRequest())).status).toBe('withheld');
    const afterHostRemoval = minted;
    expect((await send(await newGuestRequest())).status).toBe('rejected');
    expect(minted).toBe(afterHostRemoval);
    expect(await db.prepare('SELECT count(*) AS n FROM workload_sessions').first('n')).toBe(0);
    expect(await db.prepare('SELECT count(*) AS n FROM delegation_policies').first('n')).toBe(0);
    const history = await db.prepare('SELECT * FROM hyperv_direct_issuances').all();
    expect(JSON.stringify(history)).not.toContain(fake.token);
    expect(history.results).toEqual(expect.arrayContaining([expect.objectContaining({ state: 'unknown' }),
      expect.objectContaining({ withheld_reason: 'basis-changed', revocation: 'confirmed' })]));
    const exchange = prepareGithubDaDirectExchange({ status: 'verified', value: scope }, { audience: 'broker', delegatee: 'workload',
      recipient: 'workload', useMode: 'direct', permissions, expiresAt: now + 20 });
    expect(exchange).toMatchObject({ status: 'unavailable', reason: 'github-fixed-hour-unenforceable' });
  } finally { await runtime.dispose(); }
}, 60_000);
