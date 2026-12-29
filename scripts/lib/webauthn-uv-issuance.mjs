// The guest, host and GitHub sides of the issuance cases in scripts/check-webauthn-uv.mjs, made of the parts that
// apps/broker/test/hyperv-direct.test.ts already uses. Guest and host sign for real; GitHub, the VM's state and the
// Human's permission are synthetic. No real CLI or git takes part: scripts/lib/guest-trial.mjs covers those.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { base64urlEncode } from '../../packages/base64url/src/base64url.ts';

const { createServer } = await import('vite');
const { Response: RuntimeResponse } = await import('miniflare');

const ORIGIN = 'https://broker.example';
const IDS = { installationId: 17, organizationId: 29, repositoryIds: [31], userId: 7 };

/** `now` must be the fixed clock of hyperv-direct-worker.ts. */
export async function createIssuance(now) {
  const server = await createServer({ configFile: false, logLevel: 'error', server: { middlewareMode: true, hmr: false, watch: null }, optimizeDeps: { noDiscovery: true }, appType: 'custom' });
  let parts;
  try {
    parts = Object.assign({}, ...await Promise.all(['test/support/signer', 'test/support/fake-github', 'test/support/github-owner',
      'src/domain/request-content', 'src/http/hyperv-challenge', 'src/http/hyperv-request']
      .map(path => server.ssrLoadModule(`/apps/broker/${path}.ts`))));
  } finally { await server.close(); }
  const { createSigner, fakeGithub, githubOwnerResponse, canonicalJson, hypervChallengeTrial, hypervRequestTrial } = parts;

  const guest = await createSigner();
  const host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const fake = fakeGithub({ installationId: IDS.installationId, body: { repository_ids: IDS.repositoryIds,
    permissions: { contents: 'read', metadata: 'read' } } }, now, 'synthetic-client', IDS.organizationId);
  const counts = { minted: 0, revoked: 0 };
  let duringProvider = async () => {}, serial = 0, runtime, db;

  async function github(request) {
    const { origin, pathname } = new URL(request.url);
    assert.equal(origin, 'https://api.github.com', 'external access forbidden');
    if (request.method === 'GET' && pathname === `/app/installations/${IDS.installationId}`) return RuntimeResponse.json({
      id: IDS.installationId, account: { id: IDS.organizationId, type: 'Organization' }, suspended_at: null,
      permissions: { contents: 'read', metadata: 'read', members: 'read' } });
    const init = { method: request.method, headers: Object.fromEntries(request.headers), redirect: 'manual',
      body: request.method === 'POST' ? await request.text() : null };
    let response = githubOwnerResponse(request.url, init, IDS);
    if (!response) {
      response = await fake.fetch(request.url, init);
      if (request.method === 'DELETE') counts.revoked++;
      else { counts.minted++; await duringProvider(); }
    }
    return new RuntimeResponse(response.status === 204 ? null : await response.text(),
      { status: response.status, headers: Object.fromEntries(response.headers) });
  }

  async function post(url, headers, body) {
    const response = await runtime.dispatchFetch(url, { method: 'POST', redirect: 'manual', headers, body });
    assert.equal(response.status, 200, 'issuer Worker failed');
    return response.json();
  }
  async function signed({ path, purpose }, document) {
    const body = canonicalJson({ purpose, host: 'host', guest: 'guest', ...document });
    const request = await guest.sign(now, { method: 'POST', url: ORIGIN + path, body, nonce: `issuance-${++serial}` });
    return { url: request.url, headers: Object.fromEntries(request.headers), body };
  }

  return {
    env: { APP_PEM: { type: 'text', value: fake.pem } },
    outboundService: { type: 'fetcher', handler: github },
    counts,
    /** Runs once the provider has made the IAT, before the issuer receives it. */
    onMint(action) { duringProvider = async () => { duringProvider = async () => {}; await action(); }; },
    /** Registers the VM of a Human that already exists, and records their synthetic permission. */
    async enroll(startedRuntime, human) {
      runtime = startedRuntime;
      db = await runtime.getD1Database('DB');
      await db.batch([
        db.prepare("INSERT INTO hyperv_hosts VALUES ('host', ?, ?, ?, NULL)")
          .bind(human, base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', host.publicKey))), now - 60),
        db.prepare("INSERT INTO hyperv_guests VALUES ('guest', 'host', 'vm-1', '1000', 'workload', ?, ?, ?, NULL)")
          .bind(JSON.stringify(guest.publicJwk), guest.keyId, now - 60),
        db.prepare("INSERT INTO github_accounts VALUES (?, ?, ?, 'synthetic-user', ?)").bind(human, IDS.userId, IDS.userId, now),
        db.prepare(`INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
          VALUES ('binding', ?, ?, ?, 'fixture', 1)`).bind(IDS.installationId, IDS.organizationId, human),
      ]);
      assert.equal(await post(`${ORIGIN}/test/confirm`, {}, JSON.stringify('permit')), true, 'permission refused');
    },
    /** One operation signed by guest and host. Until something claims it, the same bytes may be sent again. */
    async prepare(human) {
      const asked = await signed(hypervChallengeTrial, { permitId: 'permit', humanId: human });
      const issued = await post(asked.url, asked.headers, asked.body);
      assert.ok(issued, 'issuance challenge refused');
      const { challenge } = issued;
      const { url, headers, body } = await signed(hypervRequestTrial, { challenge, operation: {
        context: { request: `request-${++serial}`, delegator: { kind: 'human', id: human }, delegatee: 'workload', recipient: 'workload', useMode: 'direct' },
        permissions: ['contents', 'metadata'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` })),
        ttl: 20, redelegates: false, parentId: null, approvalId: null } });
      const payload = Buffer.from(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
        createHash('sha256').update(body).digest('base64url'), challenge, 'vm-1', 'run-1', 'workload', guest.keyId, now, now + 300]));
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload);
      return {
        /** The token itself is only compared, so no failure can print it. */
        async send(extra = {}) {
          const before = { ...counts };
          const { status, token, expiresAt } = await post(url, { ...extra, ...headers, 'x-test-challenge': challenge,
            'x-trial-host-payload': base64urlEncode(payload), 'x-trial-host-signature': base64urlEncode(new Uint8Array(signature)) }, body);
          assert.ok(token === undefined || token === fake.token, 'unexpected token');
          return { status, handedOver: token !== undefined, expiresAt,
            minted: counts.minted - before.minted, revoked: counts.revoked - before.revoked };
        },
        /** What the ledger holds of this operation, or null if it was never claimed. */
        recorded: () => db.prepare(`SELECT uv_registration_id AS registration, valid_until AS until, state, withheld_reason AS reason, revocation
          FROM hyperv_direct_issuances WHERE challenge = ?`).bind(challenge).first(),
      };
    },
  };
}
