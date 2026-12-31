import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { githubAppJwt, importGithubAppKey } from '../src/github/app-auth.js';
import { createGithubTargetResolver } from '../src/github/resolver.js';
import { hypervChallengeTrial, verifyHypervChallengeRequest } from '../src/http/hyperv-challenge.js';
import type { CurrentEnvironment, EnvironmentEvidence } from '../src/domain/environment-authentication.js';
import { createBroker } from '../src/app.js';
import { createHypervDirectIssuer, type HypervEnvironmentPort } from '../src/http/hyperv-direct.js';
import { hypervGuestUses } from '../src/http/hyperv-guest.js';
import type { StoreDatabase } from '../src/store/index.js';
import { HypervDirectStore, type HypervDirectChallengeTarget } from '../src/store/hyperv-direct.js';
import { HypervDirectPermitStore } from '../src/store/hyperv-direct-permits.js';
import { HypervUserVerificationStore } from '../src/store/hyperv-user-verification.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';

const verified = <T>(value: T) => ({ status: 'verified' as const, value });
const now = 1_800_000_000;
const signatureConfiguration = { publicOrigin: 'https://broker.example', clockSkewSeconds: 0, maxValiditySeconds: 60 };
/** The trial's synthetic host/UV answers before the claim and after the provider
 * replied. `current: null` is an unverified answer; `at` moves the clock with it. */
export interface EnvironmentTimeline {
  readonly before?: EnvironmentChange;
  readonly after?: EnvironmentChange & { readonly at?: number; readonly uvRegistrationId?: string };
}
interface EnvironmentChange {
  readonly current?: Partial<CurrentEnvironment> | null;
  readonly uv?: Partial<Pick<EnvironmentEvidence['uv'], 'observedAt'>>;
}
/** Test-only authorities. These commands, header inputs and synthetic UV are not
 * imported by any production entry and must never be used as real verification. */
export default {
  async fetch(request: Request, env: { DB: D1Database; APP_PEM: string }, context: ExecutionContext): Promise<Response> {
    const url = new URL(request.url), path = url.pathname;
    // The real permit ledger, decided by a seeded Console Session. The earliest start
    // the ledger accepts leaves room for challenges issued before `now`.
    const permits = new HypervDirectPermitStore(env.DB);
    const actor = { sessionId: url.searchParams.get('session') ?? 'console', humanId: 'owner' };
    const confirm = async (permitId: string, product = false) => {
      const guest = permitId === 'permit-reregistered' ? 'guest-new' : 'guest';
      const basis = await env.DB.prepare(`SELECT b.id AS bindingId, max(?, a.linked_at, b.bound_at, g.created_at) AS start
        FROM github_installation_bindings b JOIN github_accounts a ON a.human_id = b.bound_by JOIN hyperv_guests g
        WHERE b.installation_id = 17 AND b.unbound_at IS NULL AND a.linked_at IS NOT NULL AND g.id = ?`)
        .bind(now - 60, guest).first<{ bindingId: string; start: number }>();
      // Only this fixture path marks a permit as a trial basis; the product router cannot.
      const fixture = new HypervDirectPermitStore({ prepare: sql => env.DB.prepare(sql), batch: statements => env.DB.batch([
        env.DB.prepare('INSERT INTO hyperv_direct_trial_permits VALUES (?)').bind(permitId), ...statements as D1PreparedStatement[]]) });
      return basis !== null && await (product ? permits : fixture).confirm(actor, product
        ? { confirmation: 'explicit-direct-iat-issuance-v2', maxIssuances: 1 } : { confirmation: 'explicit-direct-read-permit-v1' }, { permitId, host: 'host', guest, organizationId: 29, installationId: 17,
        repositoryId: 31, bindingId: basis.bindingId, githubUserId: 7, validUntil: permitId === 'short' ? now + 5 : now + 600, maxTtl: 300 },
        permitId === 'scheduled' ? now + 1 : basis.start, 100) === 'done';
    };
    // Stand-in for tests of later steps: selection is not authenticated, but every
    // request still passes the store's nonce and clock checks as a distinct one.
    const store = new HypervDirectStore(env.DB, { async challenge(candidate, at) {
      return candidate === null ? { status: 'unavailable', reason: 'Missing fixture selection' }
        : verified({ ...candidate as HypervDirectChallengeTarget, signatureUntil: at + 60, nonceUntil: at + 90,
          nonceHash: base64urlEncode(crypto.getRandomValues(new Uint8Array(32))) });
    } });
    // The real guest signature verifier; only the clock and one pause are controlled.
    if (path === hypervChallengeTrial.path) {
      const skew = Number(request.headers.get('x-test-skew') ?? 0);
      const clocks = (request.headers.get('x-test-clock') ?? String(now)).split(',').map(Number);
      const signed = new HypervDirectStore(env.DB, { async challenge(candidate, at) {
        const result = await verifyHypervChallengeRequest(env.DB, candidate as Request, { ...signatureConfiguration, clockSkewSeconds: skew }, at, hypervChallengeTrial);
        if (request.headers.has('x-test-pause')) await fetch('https://api.github.com/__test/before-claim');
        return result;
      } });
      return Response.json(await signed.challenge(request, () => clocks.length > 1 ? clocks.shift()! : clocks[0]!));
    }
    // The real product router; only the clock and one pause before commit are controlled.
    if (path.startsWith('/v1/console/hyperv/permits')) {
      const clocks = (request.headers.get('x-test-clock') ?? String(now)).split(',').map(Number);
      const database: StoreDatabase = { prepare: sql => env.DB.prepare(sql), async batch(statements) {
        if (request.headers.has('x-test-pause')) await fetch('https://api.github.com/__test/before-claim');
        return env.DB.batch(statements as D1PreparedStatement[]);
      } };
      return createBroker({ database,
        ...(request.headers.has('x-test-unlimited') ? {} : { limits: { approvalDurationSeconds: 300, maxGrantDurationSeconds: 1200, permitMaxIssuances: 1 } }),
        resolveGithubTarget: createGithubTargetResolver({ app: { key: await importGithubAppKey(env.APP_PEM), clientId: 'synthetic-client' },
          store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB), fetch: globalThis.fetch, now: () => now }), now: () => clocks.length > 1 ? clocks.shift()! : clocks[0]!,
        consoleLogin: { issuer: 'https://issuer.example', clientId: 'synthetic', clientSecret: 'synthetic', hostedDomain: 'example.test',
          algorithms: ['RS256'], consoleOrigin: 'https://broker.example', sessionLifetimeSeconds: 600, loginLifetimeSeconds: 300 } }).fetch(request);
    }
    if (path === '/test/confirm') return Response.json(await confirm(await request.json()));
    if (path === '/test/consent') return Response.json(await confirm(await request.json(), true));
    if (path === '/test/withdraw') return Response.json(await permits.withdraw(actor, await request.json(), now) === 'done');
    if (path === '/test/relink' || path === '/test/reconfirm') {
      const at = await request.json<number>(), identity = new GithubIdentityStore(env.DB);
      const link = () => identity.link('owner', { userId: 7, login: 'synthetic-user' }, at);
      return Response.json(path === '/test/reconfirm' ? await link() : [await identity.unlink('owner', 'console', at), await link()]);
    }
    if (path === '/test/challenge') {
      const { target, at } = await request.json<{ target: unknown; at: number }>();
      return Response.json(await store.challenge(target, () => at));
    }
    // Skips only the WebAuthn signature, which the product's own Console test covers.
    if (path === '/test/verify-user') {
      const at = await request.json<number>(), uv = new HypervUserVerificationStore(env.DB);
      const selected = await uv.select((await uv.list('owner', at))[0]!.id, actor, at);
      return Response.json(selected && await uv.accept(selected, actor, at));
    }
    // The real product router, authorizer and ledgers. Only GitHub and the clock are synthetic.
    if (Object.values(hypervGuestUses).some(use => use.path === path)) {
      let clock = Number(request.headers.get('x-test-clock'));
      const app = { key: await importGithubAppKey(env.APP_PEM), clientId: 'synthetic-client' };
      const network = { now: () => clock, fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
        const response = await fetch(input as RequestInfo, init);
        // The last step of the owner check, before the check's IAT is revoked.
        if (String(input).includes('/memberships/')) clock = Number(request.headers.get('x-test-checked-at') ?? clock);
        return response;
      } };
      return createBroker({ database: env.DB, signature: signatureConfiguration, githubApp: app, ...network,
        waitUntil: work => context.waitUntil(work), resolveGithubTarget: createGithubTargetResolver({ app, ...network,
          store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB) }) }).fetch(request);
    }
    let clock = now;
    let observations = 0;
    const scenario = request.headers.get('x-test-environment');
    const { before, after } = JSON.parse(request.headers.get('x-test-timeline') ?? '{}') as EnvironmentTimeline;
    const key = await importGithubAppKey(env.APP_PEM);
    const provider = { fetch: globalThis.fetch, now: () => clock, jwt: () => githubAppJwt(key, 'synthetic-client', clock) };
    const resolveGithubTarget = createGithubTargetResolver({ app: { key, clientId: 'synthetic-client' },
      store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB), ...provider });
    // Every check before the claim is complete here, so only the claim can see this change.
    const claim = store.claim.bind(store);
    store.claim = async (...input) => {
      if (scenario === 'change-before-claim') await fetch('https://api.github.com/__test/before-claim');
      return claim(...input);
    };
    const environment: HypervEnvironmentPort = async o => {
        observations++;
        if (scenario === 'expiry-during-provider' && observations > 2) clock = now + 301;
        if (scenario === 'signature-expiry-before-claim' || (scenario === 'signature-expiry-during-provider' && observations > 2)) clock = now + 31;
        if (scenario === 'challenge-expiry-before-claim') clock = now + 31;
        if (scenario === 'challenge-expiry-during-provider' && observations > 2) clock = now + 11;
        const later = observations > 2 ? after : undefined;
        clock = later?.at ?? clock;
        const change = { ...before, ...later };
        if (scenario === 'refresh-attestation') {
          // An untrusted mutation of this port's independent copy cannot refresh
          // the verified observation retained by the issuance owner.
          Object.assign(o.attestation, { observedAt: now, validUntil: now + 300 });
        }
        const c = o.request.operation.context;
        return { selection: null, current: change.current === null ? { status: 'unavailable', reason: 'Unverified fixture state' } : verified({ human: 'owner', host: 'host', loginGeneration: 'login-1',
          vm: 'vm-1', runGeneration: scenario === 'run-mismatch' ? 'run-2' : 'run-1', workload: 'workload',
          presenterKeyRef: o.guest.presenterKeyRef, guestRegistrationId: o.guest.id, login: 'active' as const,
          running: scenario !== 'stopped' && !(scenario === 'stop-during-provider' && observations > 2),
          revoked: false, hostRegistered: true, vmPermissionUntil: now + 600, loginUntil: now + 600, ...change.current }),
          // Do not look up the ID here: the issuing statements must detect removal
          // even if this port continues to report the original registration.
          evidence: verified({ uvRegistrationId: (observations > 2 ? after?.uvRegistrationId : undefined)
              ?? request.headers.get('x-test-uv-registration') ?? '',
            authentication: { context: c, actor: 'workload', sessionId: 'synthetic-vm-auth', sessionUntil: now + 600 },
            attestation: o.attestation, uv: { kind: 'uv' as const, mode: 'reusable' as const, observedAt: now - 1,
              validUntil: scenario === 'uv-expired' ? now : now + 600, human: 'owner', host: 'host',
              loginGeneration: scenario === 'login-mismatch' ? 'login-2' : 'login-1', ...change.uv } }) };
    };
    const issue = createHypervDirectIssuer({ database: env.DB, store, signatureConfiguration, provider, resolveGithubTarget, environment });
    const result = await issue(request, {
      payload: base64urlDecode(request.headers.get('x-trial-host-payload') ?? ''),
      signature: base64urlDecode(request.headers.get('x-trial-host-signature') ?? ''),
    }, request.headers.get('x-test-challenge')!);
    return Response.json(result.status === 'delivered' ? { ...result, token: result.token.reveal() } : result);
  },
};
