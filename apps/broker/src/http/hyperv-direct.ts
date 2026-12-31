import { base64urlEncode } from '@mitomein/base64url';
import { withinDaScope } from '../domain/da-assertion.js';
import { createDaIssuanceState, type DaIssuanceChecks, type DaPolicy } from '../domain/da-issuance.js';
import { EnvironmentDaIssuer, type EnvironmentIssueInput, type EnvironmentEvidence } from '../domain/environment-authentication.js';
import type { HypervHostEvidence } from '../domain/hyperv-host-evidence.js';
import type { Evidence } from '../domain/policy.js';
import { canonicalJson } from '../domain/request-content.js';
import { createInstallationToken, revokeInstallationToken, type IssuanceDependencies, type ProviderToken } from '../github/installation-token.js';
import type { ProbeRevocation } from '../github/owner.js';
import type { GithubTargetResolver } from '../github/resolver.js';
import { prepareInstallationTokenRequest, verifyInstallationTokenScope, type ResolvedScope } from '../github/scope.js';
import type { DirectBasis, HypervDirectChallenged, HypervDirectLedger, HypervDirectWithheldReason } from '../store/hyperv-direct.js';
import { hypervRequestTrial, verifyHypervRequest, type RegisteredObservation as Observation } from './hyperv-request.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
/** Whether GitHub reported every repository of this sanitized response as private. */
const onlyPrivate = (response: Evidence<unknown>): boolean => response.status === 'verified'
  && (response.value as { readonly repositories: readonly { readonly private?: true }[] }).repositories.every(r => r.private === true);
const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0 && Number.isSafeInteger(n + 3660);
type EnvironmentObservation = Pick<EnvironmentIssueInput, 'current' | 'selection'> & {
  readonly evidence: Evidence<Omit<EnvironmentEvidence, 'attestation'> & {
    /** The WebAuthn registration whose key verified this UV, not the key itself:
     * the same key registered again is a different registration. */
    readonly uvRegistrationId: string;
  }>;
};
/** Only a verified lock state is folded: a screen lock alone does not stop normal
 * UV, while every other difference, including a logout, must still withhold. */
const ignoringScreenLock = (e: EnvironmentObservation): EnvironmentObservation =>
  e.current.status === 'verified' && e.current.value.login === 'locked'
    ? { ...e, current: { ...e.current, value: { ...e.current.value, login: 'active' } } } : e;
const sameEnvironment = (a: EnvironmentObservation, b: EnvironmentObservation): boolean =>
  canonicalJson(ignoringScreenLock(a)) === canonicalJson(ignoringScreenLock(b));
/** The trial's host/UV authority, supplied by tests. It answers with the live state of
 * the host, which the product has no source for: see hyperv-guest-issuer.ts. Asked before
 * the claim, after the GitHub check and before delivery. */
export type HypervEnvironmentPort = (observation: Observation) => Promise<EnvironmentObservation>;
/** A verified request, and the one permit it may be evaluated against. */
export interface HypervDirectCandidate {
  readonly observation: Observation;
  readonly basis: DirectBasis;
  readonly challenge: { readonly issuedAt: number; readonly until: number };
  readonly policy: DaPolicy;
  readonly checks: Omit<DaIssuanceChecks, 'authentication'>;
}
export interface HypervDirectAuthorization {
  readonly uvRegistrationId: string;
  /** Before the claim may expire. The issuer shortens it further, never extends it. */
  readonly until: number;
  /** Reads again, after the GitHub check and before delivery, what can change and that
   * this authorizer has a source for. False or an exception stops the issuance. */
  unchanged(): Promise<boolean>;
}
/** Decides on a request before the claim, without changing the issuance ledger. An
 * exception means the outcome is unknown. */
export type HypervDirectAuthorizer = (candidate: HypervDirectCandidate) =>
  Promise<HypervDirectAuthorization | 'rejected' | 'confirmation-required'>;
export interface HypervDirectIssuance {
  readonly provider: IssuanceDependencies;
  readonly resolveGithubTarget: GithubTargetResolver;
}
export interface HypervDirectDependencies extends HypervDirectIssuance {
  readonly environment: HypervEnvironmentPort;
  readonly database: D1Database;
  readonly store: HypervDirectLedger;
  readonly signatureConfiguration: unknown;
}
export type HypervDirectResult =
  | { readonly status: 'delivered'; readonly issuanceId: string; readonly token: ProviderToken; readonly expiresAt: number }
  /** Nothing was claimed. The challenge is used up by a wait for the Human's UV. */
  | { readonly status: 'confirmation-required' }
  /** `cancelled`: the attempt is used, but no IAT was requested for the guest. */
  | { readonly status: 'rejected' | 'cancelled' | 'unavailable' | 'withheld' | 'unknown' | 'failed' };

/** The trial's rule: the complete environment/Policy evaluator over a live port. */
function trialAuthorizer(port: HypervEnvironmentPort, now: () => number): HypervDirectAuthorizer {
  return async ({ observation: o, basis: { permit: p }, policy, checks }) => {
    const environment = structuredClone(await port(structuredClone(o)));
    // The initial read-only path uses normal UV only. It must not accidentally
    // expose an operation-UV success without its durable one-time consumption.
    if (environment.evidence.status !== 'verified' || environment.evidence.value.uv.mode !== 'reusable') return 'rejected';
    const { uvRegistrationId, ...evidence } = environment.evidence.value;
    if (!uvRegistrationId) return 'rejected';
    const at = now();
    if (!time(at)) throw new Error('Clock unavailable');
    const state = createDaIssuanceState({ human: p.humanId, maxTtl: p.maxTtl, now: at },
      verified({ human: p.humanId, policies: [policy], approvals: [] }));
    const result = new EnvironmentDaIssuer(state, () => { throw new Error('Operation UV unsupported'); }).issue(at, {
      ...environment, evidence: verified({ ...evidence, attestation: structuredClone(o.attestation) }),
      request: verified(o.request), policy: verified({ policyId: p.id, limits: {}, uvMode: 'reusable' }), checks });
    return result.status !== 'issued' ? 'rejected' : { uvRegistrationId, until: result.delegation.expiresAt,
      unchanged: async () => sameEnvironment(structuredClone(await port(structuredClone(o))), environment) };
  };
}

/** #128 internal direct-IAT trial, never a DA exchange plan. No product
 * router/configuration enables this path; tests supply the isolated schema and
 * authenticated authorities. */
export function createHypervDirectIssuer(deps: HypervDirectDependencies) {
  /** `challenge` is an untrusted lookup key; the issued row, not the caller,
   * fixes the permission and registrations that the guest must have signed. */
  return async (request: Request, hostEvidence: HypervHostEvidence, challenge: string): Promise<HypervDirectResult> => {
    try {
      const started = deps.provider.now();
      if (!time(started)) return { status: 'unavailable' };
      const challenged = await deps.store.challenged(challenge, started);
      if (!challenged) return { status: 'rejected' };
      const p = challenged.basis.permit;
      const observation = await verifyHypervRequest(deps.database, request, hostEvidence,
        verified({ humanId: p.humanId, host: p.host, guest: p.guest, challenge }), deps.signatureConfiguration, started, hypervRequestTrial);
      if (observation.status !== 'verified') return { status: 'rejected' };
      return await issueHypervDirect(deps, deps.store, trialAuthorizer(deps.environment, deps.provider.now),
        { ...challenged, challenge, at: started }, observation.value);
    } catch { return { status: 'unavailable' }; }
  };
}

/** Issues at most one IAT on a challenge already looked up in `store`, for a request
 * already verified against that row. The product and the trial differ only in their
 * ledger and authorizer. `rejected` means that this call claimed nothing and asked
 * GitHub nothing.
 * The probe IAT of `resolveGithubTarget` never leaves the Broker. The guest's IAT
 * outlives the permit by up to one hour, which only a consent to issue accepts. */
export async function issueHypervDirect(deps: HypervDirectIssuance, store: HypervDirectLedger, authorize: HypervDirectAuthorizer,
  challenged: HypervDirectChallenged & { readonly challenge: string; readonly at: number },
  o: Observation): Promise<HypervDirectResult> {
  let token: ProviderToken | undefined, issuanceId: string | undefined;
  let revocationAttempted = false;
  // Claimed, or perhaps claimed, while no IAT was requested for the guest.
  let unrequested = false, probe: ProbeRevocation = 'not_issued';
  const revoke = async () => {
    if (!token || !issuanceId || revocationAttempted) return;
    revocationAttempted = true;
    try { await store.revocation(issuanceId, 'requested', deps.provider.now()); } catch { /* still try provider */ }
    const result = await revokeInstallationToken(token, deps.provider);
    await store.revocation(issuanceId, result, deps.provider.now());
  };
  try {
    const { basis, until: challengeUntil, at: started } = challenged, p = basis.permit, operation = o.request.operation;
    if (o.guest.humanId !== p.humanId || o.guest.host !== p.host || o.guest.id !== p.guest
      || o.request.challenge !== challenged.challenge) return { status: 'rejected' };
    const scope: ResolvedScope = { organizationId: p.organizationId, installationId: p.installationId,
      repositoryIds: [p.repositoryId], permissions: { contents: 'read', metadata: 'read' } };
    const prepared = prepareInstallationTokenRequest(verified(scope));
    if (prepared.status !== 'prepared' || operation.parentId !== null || operation.approvalId !== null || operation.redelegates
      || operation.context.useMode !== 'direct' || operation.context.recipient !== o.guest.workload
      || !withinDaScope(operation.permissions, prepared.capabilities)
      || !withinDaScope(prepared.capabilities, operation.permissions)) return { status: 'rejected' };
    const policy = { policy: { id: p.id, delegator: p.humanId, permissionSetId: p.id,
      condition: { kind: 'hyperv' as const, target: { kind: 'vm' as const, host: p.host, vm: o.guest.vm,
        presenterKeyRef: o.guest.presenterKeyRef, guestRegistrationId: p.guest } }, rule: 'Permit' as const,
      validFrom: p.validFrom, validUntil: p.validUntil, maxGrantDuration: p.maxTtl, permissions: prepared.capabilities },
      binding: { delegator: { kind: 'human' as const, id: p.humanId }, delegatee: o.guest.workload,
        recipient: o.guest.workload, useMode: 'direct' as const }, allowsRedelegation: false };
    // Reuse the existing Policy evaluator. Its candidate supplies only the authorization
    // deadline; no DA record or Assertion is emitted.
    const authorization = await authorize({ observation: o, basis, challenge: { issuedAt: challenged.issuedAt, until: challengeUntil }, policy,
      checks: { presenter: verified({ context: operation.context, presenterKeyRef: o.guest.presenterKeyRef, sessionUntil: p.validUntil }),
        verifier: verified({ context: operation.context, permissions: prepared.capabilities, audience: 'hyperv-direct-iat' }),
        authority: verified(prepared.capabilities), mandatoryApproval: prepared.mandatoryApproval },
    });
    if (typeof authorization === 'string') return { status: authorization };
    const { uvRegistrationId } = authorization;
    const claimAt = deps.provider.now();
    if (!time(claimAt) || claimAt < started) return { status: 'unavailable' };
    issuanceId = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const authorizedUntil = Math.min(authorization.until, o.signatureUntil, challengeUntil);
    // Before the GitHub check, whose probe IAT a resent request must not multiply.
    unrequested = true;
    if (!await store.claim(issuanceId, basis, uvRegistrationId, { id: operation.context.request, digest: o.request.requestDigest,
      challenge: o.request.challenge }, authorizedUntil, claimAt)) { unrequested = false; return { status: 'rejected' }; }
    // This proves the current link, Human owner authority and private repository, not
    // just App access. The IAT's own response shows any later change of visibility.
    probe = 'unknown' as ProbeRevocation; // the callback below may change it
    const resolved = await deps.resolveGithubTarget(structuredClone(scope), p.humanId, revocation => { probe = revocation; });
    const matches = resolved.status === 'verified' && canonicalJson(resolved.value.scope) === canonicalJson(scope)
      && resolved.value.bindingId === basis.bindingId && resolved.value.githubUserId === basis.githubUserId
      && resolved.value.privateRepositoryIds.has(p.repositoryId);
    // The check takes time, so everything it might have outlived is read again. The
    // database comes last and fixes the order against any withdrawal.
    // A probe IAT that may still be valid must not be joined by another IAT.
    const unchanged = matches && probe === 'confirmed' && await authorization.unchanged();
    const checkedAt = deps.provider.now();
    if (!time(checkedAt) || checkedAt < claimAt) throw new Error('Clock unavailable');
    if (!unchanged || !await store.request(issuanceId, checkedAt)) {
      await store.cancel(issuanceId, probe, checkedAt);
      unrequested = false;
      return { status: 'cancelled' };
    }
    unrequested = false;
    const result = await createInstallationToken(prepared.request, { ...deps.provider, jwt: async () => {
      const jwt = await deps.provider.jwt();
      const at = deps.provider.now();
      if (!time(at) || at < checkedAt || at >= authorizedUntil) throw new Error('Issuance proof expired');
      return jwt;
    } });
    if (result.status === 'issued') token = result.token;
    const resultAt = deps.provider.now();
    if (!time(resultAt) || resultAt < checkedAt) throw new Error('Clock unavailable');
    if (!await store.result(issuanceId, result.status, result.status === 'issued' ? result.expiresAt : null, resultAt)) {
      throw new Error('Result persistence unavailable');
    }
    if (result.status !== 'issued') return { status: result.status };
    let reason: HypervDirectWithheldReason | undefined;
    if (verifyInstallationTokenScope(verified(scope), result.response, { organizationId: p.organizationId }).status !== 'matched'
      || !onlyPrivate(result.response)) reason = 'scope-mismatch';
    else if (result.expiresAt <= resultAt || result.expiresAt > checkedAt + 3660) reason = 'expiry-out-of-range';
    // Read again what the authorizer has a source for, as well as the database basis.
    const unaltered = await authorization.unchanged();
    const deliveryAt = deps.provider.now();
    if (!time(deliveryAt) || deliveryAt < resultAt) throw new Error('Clock unavailable');
    if (!unaltered) reason ??= 'environment-changed';
    if (!reason && !await store.deliver(issuanceId, deliveryAt)) reason = 'basis-changed';
    if (reason) {
      await store.withhold(issuanceId, reason, deliveryAt);
      await revoke();
      return { status: 'withheld' };
    }
    return { status: 'delivered', issuanceId, token: result.token, expiresAt: result.expiresAt };
  } catch {
    // A row left 'claimed' without a recorded check also means that none was requested.
    try { if (unrequested && issuanceId) await store.cancel(issuanceId, probe, deps.provider.now()); } catch { /* as above */ }
    try { await revoke(); } catch { /* no provider diagnostics or secrets escape */ }
    return { status: 'unavailable' };
  }
}
