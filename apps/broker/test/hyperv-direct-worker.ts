import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { githubAppJwt, importGithubAppKey } from '../src/github/app-auth.js';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { hypervChallengeTrial, verifyHypervChallengeRequest } from '../src/http/hyperv-challenge.js';
import type { CurrentEnvironment, EnvironmentEvidence } from '../src/domain/environment-authentication.js';
import type { Evidence } from '../src/domain/policy.js';
import { createConsoleHypervPermitHandlers } from '../src/http/console-hyperv-permits.js';
import { createHypervDirectIssuer } from '../src/http/hyperv-direct.js';
import type { StoreDatabase } from '../src/store/index.js';
import { HypervDirectStore, type HypervDirectAuthority, type HypervDirectChallengeTarget, type HypervDirectPermit } from '../src/store/hyperv-direct.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import webauthnRegistrationTrial from './webauthn-registration-worker.js';

const verified = <T>(value: T) => ({ status: 'verified' as const, value });
const now = 1_800_000_000;
/** A TLS harness signs for its own loopback listener; no other origin can be named. */
const signatureConfigurationFor = (loopback?: string) => {
  if (loopback !== undefined && !/^https:\/\/localhost:\d+$/.test(loopback)) throw new Error('Loopback origin required');
  return { publicOrigin: loopback ?? 'https://broker.example', clockSkewSeconds: 0, maxValiditySeconds: 60 };
};
/** Synthetic host/UV answers before the claim and after the provider replied.
 * `current: null` is an unverified answer; `at` moves the clock with the latter. */
export interface EnvironmentTimeline {
  readonly before?: EnvironmentChange;
  readonly after?: EnvironmentChange & { readonly at?: number; readonly uvRegistrationId?: string };
}
interface EnvironmentChange {
  readonly current?: Partial<CurrentEnvironment> | null;
  readonly uv?: Partial<Pick<EnvironmentEvidence['uv'], 'observedAt'>>;
}
/** Replaces the synthetic person, logon and UV. It gets no request, so nothing sent
 * can choose among them. Only a Worker that wraps this one can supply it in code. */
export type LogonObserver = () => Promise<Evidence<{
  readonly logon: Pick<CurrentEnvironment, 'human' | 'host' | 'loginGeneration' | 'login'>;
  readonly uv: EnvironmentEvidence['uv'];
  readonly uvRegistrationId: string;
}>>;
/** Test-only authorities. These commands, header inputs and synthetic UV are not
 * imported by any production entry and must never be used as real verification. */
export default {
  async fetch(request: Request, env: { DB: D1Database; APP_PEM: string; LOOPBACK_ORIGIN?: string; LOGON?: LogonObserver }): Promise<Response> {
    const signatureConfiguration = signatureConfigurationFor(env.LOOPBACK_ORIGIN);
    const human: Pick<HypervDirectAuthority, 'confirm' | 'withdraw'> = {
      async confirm(candidate) {
        if (typeof candidate !== 'string') return { status: 'unavailable', reason: 'Missing fixture confirmation' };
        return verified({ id: candidate, humanId: 'owner', host: 'host', guest: candidate === 'permit-reregistered' ? 'guest-new' : 'guest', organizationId: 29,
          installationId: 17, repositoryId: 31, validFrom: candidate === 'scheduled' ? now + 1 : candidate === 'permit-reregistered' ? now : now - 60,
          validUntil: candidate === 'short' ? now + 5 : now + 600,
          maxTtl: 300, authorityReference: 'explicit-synthetic-human-decision' } satisfies HypervDirectPermit);
      },
      async withdraw(candidate) {
        return typeof candidate === 'string' ? verified({ humanId: 'owner', permitId: candidate })
          : { status: 'unavailable', reason: 'Missing fixture withdrawal' };
      },
    };
    // Stand-in for tests of later steps: selection is not authenticated, but every
    // request still passes the store's nonce and clock checks as a distinct one.
    const store = new HypervDirectStore(env.DB, { ...human, async challenge(candidate, at) {
      return candidate === null ? { status: 'unavailable', reason: 'Missing fixture selection' }
        : verified({ ...candidate as HypervDirectChallengeTarget, signatureUntil: at + 60, nonceUntil: at + 90,
          nonceHash: base64urlEncode(crypto.getRandomValues(new Uint8Array(32))) });
    } });
    const path = new URL(request.url).pathname;
    // The real registration store; only its verification port is synthetic.
    if (path === '/test/webauthn') return webauthnRegistrationTrial.fetch(request, env);
    // The real guest signature verifier; only the clock and one pause are controlled.
    if (path === hypervChallengeTrial.path) {
      const skew = Number(request.headers.get('x-test-skew') ?? 0);
      const clocks = (request.headers.get('x-test-clock') ?? String(now)).split(',').map(Number);
      const signed = new HypervDirectStore(env.DB, { ...human, async challenge(candidate, at) {
        const result = await verifyHypervChallengeRequest(env.DB, candidate as Request, { ...signatureConfiguration, clockSkewSeconds: skew }, at);
        if (request.headers.has('x-test-pause')) await fetch('https://api.github.com/__test/before-claim');
        return result;
      } });
      return Response.json(await signed.challenge(request, () => clocks.length > 1 ? clocks.shift()! : clocks[0]!));
    }
    // The real Console handlers; only the clock and one pause before commit are controlled.
    if (path === '/test/console/confirm' || path === '/test/console/withdraw') {
      const clocks = (request.headers.get('x-test-clock') ?? String(now)).split(',').map(Number);
      const database: StoreDatabase = { prepare: sql => env.DB.prepare(sql), async batch(statements) {
        if (request.headers.has('x-test-pause')) await fetch('https://api.github.com/__test/before-claim');
        return env.DB.batch(statements as D1PreparedStatement[]);
      } };
      const handlers = createConsoleHypervPermitHandlers({ database, now: () => clocks.length > 1 ? clocks.shift()! : clocks[0]!,
        config: { issuer: 'https://issuer.example', clientId: 'synthetic', clientSecret: 'synthetic', hostedDomain: 'example.test',
          algorithms: ['RS256'], consoleOrigin: 'https://broker.example', sessionLifetimeSeconds: 600, loginLifetimeSeconds: 300 } });
      return path === '/test/console/confirm' ? handlers.confirm(request) : handlers.withdraw(request);
    }
    if (path === '/test/confirm') return Response.json(await store.confirm(await request.json()));
    if (path === '/test/withdraw') return Response.json(await store.withdraw(await request.json(), now));
    if (path === '/test/relink' || path === '/test/reconfirm') {
      const at = await request.json<number>(), identity = new GithubIdentityStore(env.DB);
      const link = () => identity.link('owner', { userId: 7, login: 'synthetic-user' }, at);
      return Response.json(path === '/test/reconfirm' ? await link() : [await identity.unlink('owner', 'console', at), await link()]);
    }
    if (path === '/test/challenge') {
      const { target, at } = await request.json<{ target: unknown; at: number }>();
      return Response.json(await store.challenge(target, () => at));
    }
    let clock = now;
    let observations = 0;
    const scenario = request.headers.get('x-test-environment');
    const { before, after } = JSON.parse(request.headers.get('x-test-timeline') ?? '{}') as EnvironmentTimeline;
    const key = await importGithubAppKey(env.APP_PEM);
    const provider = { fetch: globalThis.fetch, now: () => clock, jwt: () => githubAppJwt(key, 'synthetic-client', clock) };
    const resolveGithubScope = createGithubScopeResolver({ app: { key, clientId: 'synthetic-client' },
      store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB), ...provider });
    const issue = createHypervDirectIssuer({ database: env.DB, store, provider, resolveGithubScope,
      signatureConfiguration,
      async environment(o) {
        const authentication = { context: o.request.operation.context, actor: 'workload', sessionId: 'synthetic-vm-auth', sessionUntil: now + 600 };
        const vm = { vm: 'vm-1', runGeneration: 'run-1', workload: 'workload', presenterKeyRef: o.guest.presenterKeyRef,
          guestRegistrationId: o.guest.id, running: true, revoked: false, hostRegistered: true, vmPermissionUntil: now + 600, loginUntil: now + 600 };
        // With an observer, test headers cannot supply the person, logon or UV.
        if (env.LOGON) {
          const observed = await env.LOGON();
          if (observed.status !== 'verified') return { selection: null, current: observed, evidence: observed };
          const { logon, uv, uvRegistrationId } = observed.value;
          return { selection: null, current: verified({ ...vm, ...logon }),
            evidence: verified({ uvRegistrationId, authentication, attestation: o.attestation, uv }) };
        }
        observations++;
        // Scope resolution is complete here, so only the claim can see this change.
        if (scenario === 'change-before-claim' && observations === 1) await fetch('https://api.github.com/__test/before-claim');
        if (scenario === 'expiry-during-provider' && observations > 1) clock = now + 301;
        if (scenario === 'signature-expiry-before-claim' || (scenario === 'signature-expiry-during-provider' && observations > 1)) clock = now + 31;
        if (scenario === 'challenge-expiry-before-claim') clock = now + 31;
        if (scenario === 'challenge-expiry-during-provider' && observations > 1) clock = now + 11;
        if (observations > 1) clock = after?.at ?? clock;
        const change = { ...before, ...(observations > 1 ? after : {}) };
        if (scenario === 'refresh-attestation') {
          // An untrusted mutation of this port's independent copy cannot refresh
          // the verified observation retained by the issuance owner.
          Object.assign(o.attestation, { observedAt: now, validUntil: now + 300 });
        }
        return { selection: null, current: change.current === null ? { status: 'unavailable', reason: 'Unverified fixture state' } : verified({
          ...vm, human: 'owner', host: 'host', loginGeneration: 'login-1', login: 'active' as const,
          runGeneration: scenario === 'run-mismatch' ? 'run-2' : 'run-1',
          running: scenario !== 'stopped' && !(scenario === 'stop-during-provider' && observations > 1), ...change.current }),
          // Do not look up the ID here: the issuing statements must detect removal
          // even if this port continues to report the original registration.
          evidence: verified({ uvRegistrationId: (observations > 1 ? after?.uvRegistrationId : undefined)
              ?? request.headers.get('x-test-uv-registration') ?? '',
            authentication, attestation: o.attestation, uv: { kind: 'uv' as const, mode: 'reusable' as const, observedAt: now - 1,
              validUntil: scenario === 'uv-expired' ? now : now + 600, human: 'owner', host: 'host',
              loginGeneration: scenario === 'login-mismatch' ? 'login-2' : 'login-1', ...change.uv } }) };
      } });
    const result = await issue(request, {
      payload: base64urlDecode(request.headers.get('x-trial-host-payload') ?? ''),
      signature: base64urlDecode(request.headers.get('x-trial-host-signature') ?? ''),
    }, request.headers.get('x-test-challenge')!);
    return Response.json(result.status === 'delivered' ? { ...result, token: result.token.reveal() } : result);
  },
};
