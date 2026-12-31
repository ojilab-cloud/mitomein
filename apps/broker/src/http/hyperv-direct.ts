import { base64urlEncode } from '@mitomein/base64url';
import { withinDaScope } from '../domain/da-assertion.js';
import { createDaIssuanceState } from '../domain/da-issuance.js';
import { EnvironmentDaIssuer, type EnvironmentIssueInput, type EnvironmentEvidence } from '../domain/environment-authentication.js';
import type { HypervHostEvidence } from '../domain/hyperv-host-evidence.js';
import type { Evidence } from '../domain/policy.js';
import { canonicalJson } from '../domain/request-content.js';
import { createInstallationToken, revokeInstallationToken, type IssuanceDependencies, type ProviderToken } from '../github/installation-token.js';
import type { GithubScopeResolver } from '../github/resolver.js';
import { prepareInstallationTokenRequest, verifyInstallationTokenScope, type ResolvedScope } from '../github/scope.js';
import { HypervDirectStore, type HypervDirectWithheldReason } from '../store/hyperv-direct.js';
import { verifyHypervRequest } from './hyperv-request.js';

type Observation = Extract<Awaited<ReturnType<typeof verifyHypervRequest>>, { status: 'verified' }>['value'];
const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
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
export interface HypervDirectDependencies {
  readonly database: D1Database;
  readonly store: HypervDirectStore;
  readonly signatureConfiguration: unknown;
  readonly provider: IssuanceDependencies;
  readonly resolveGithubScope: GithubScopeResolver;
  /** Trusted host/UV authority, not decoded guest flags. This trial provides no
   * production implementation. The observed login/run generations must be live. */
  readonly environment: (observation: Observation) => Promise<EnvironmentObservation>;
}
export type HypervDirectResult =
  | { readonly status: 'delivered'; readonly issuanceId: string; readonly token: ProviderToken; readonly expiresAt: number }
  | { readonly status: 'rejected' | 'unavailable' | 'withheld' | 'unknown' | 'failed' };

/** #128 internal direct-IAT trial, never a DA exchange plan. Fixed one-hour
 * residual access is accepted only here. No product router/configuration enables
 * this path; tests supply the isolated schema and authenticated authorities. */
export function createHypervDirectIssuer(deps: HypervDirectDependencies) {
  /** `challenge` is an untrusted lookup key; the issued row, not the caller,
   * fixes the permission and registrations that the guest must have signed. */
  return async (request: Request, hostEvidence: HypervHostEvidence, challenge: string): Promise<HypervDirectResult> => {
    let token: ProviderToken | undefined, issuanceId: string | undefined;
    let revocationAttempted = false;
    const revoke = async () => {
      if (!token || !issuanceId || revocationAttempted) return;
      revocationAttempted = true;
      try { await deps.store.revocation(issuanceId, 'requested', deps.provider.now()); } catch { /* still try provider */ }
      const result = await revokeInstallationToken(token, deps.provider);
      await deps.store.revocation(issuanceId, result, deps.provider.now());
    };
    try {
      const started = deps.provider.now();
      if (!time(started)) return { status: 'unavailable' };
      const challenged = await deps.store.challenged(challenge, started);
      if (!challenged) return { status: 'rejected' };
      const { basis, until: challengeUntil } = challenged, p = basis.permit;
      const observation = await verifyHypervRequest(deps.database, request, hostEvidence,
        verified({ humanId: p.humanId, host: p.host, guest: p.guest, challenge }), deps.signatureConfiguration, started);
      if (observation.status !== 'verified') return { status: 'rejected' };
      const o = observation.value, operation = o.request.operation;
      const scope: ResolvedScope = { organizationId: p.organizationId, installationId: p.installationId,
        repositoryIds: [p.repositoryId], permissions: { contents: 'read', metadata: 'read' } };
      const prepared = prepareInstallationTokenRequest(verified(scope));
      if (prepared.status !== 'prepared' || operation.parentId !== null || operation.approvalId !== null || operation.redelegates
        || operation.context.useMode !== 'direct' || operation.context.recipient !== o.guest.workload
        || !withinDaScope(operation.permissions, prepared.capabilities)
        || !withinDaScope(prepared.capabilities, operation.permissions)) return { status: 'rejected' };
      // Scope resolution proves current Human owner authority, not just App access.
      const resolved = await deps.resolveGithubScope(structuredClone(scope), p.humanId);
      if (resolved.status !== 'verified' || canonicalJson(resolved.value) !== canonicalJson(scope)) return { status: 'rejected' };
      const environment = structuredClone(await deps.environment(structuredClone(o)));
      // The initial read-only path uses normal UV only. It must not accidentally
      // expose an operation-UV success without its durable one-time consumption.
      if (environment.evidence.status !== 'verified' || environment.evidence.value.uv.mode !== 'reusable') return { status: 'rejected' };
      const { uvRegistrationId, ...evidence } = environment.evidence.value;
      if (!uvRegistrationId) return { status: 'rejected' };
      const evaluatedAt = deps.provider.now();
      if (!time(evaluatedAt) || evaluatedAt < started) return { status: 'unavailable' };
      const policy = { policy: { id: p.id, delegator: p.humanId, permissionSetId: p.id,
        condition: { kind: 'hyperv' as const, target: { kind: 'vm' as const, host: p.host, vm: o.guest.vm,
          presenterKeyRef: o.guest.presenterKeyRef, guestRegistrationId: p.guest } }, rule: 'Permit' as const,
        validFrom: p.validFrom, validUntil: p.validUntil, maxGrantDuration: p.maxTtl, permissions: prepared.capabilities },
        binding: { delegator: { kind: 'human' as const, id: p.humanId }, delegatee: o.guest.workload,
          recipient: o.guest.workload, useMode: 'direct' as const }, allowsRedelegation: false };
      const state = createDaIssuanceState({ human: p.humanId, maxTtl: p.maxTtl, now: evaluatedAt },
        verified({ human: p.humanId, policies: [policy], approvals: [] }));
      // Reuse the existing complete environment/Policy evaluator. This candidate
      // supplies only the authorization deadline; no DA record or Assertion is emitted.
      const authorization = new EnvironmentDaIssuer(state, () => { throw new Error('Operation UV unsupported'); }).issue(evaluatedAt, {
        ...environment, evidence: verified({ ...evidence, attestation: structuredClone(o.attestation) }),
        request: verified(o.request), policy: verified({ policyId: p.id, limits: {}, uvMode: 'reusable' }),
        checks: { presenter: verified({ context: operation.context, presenterKeyRef: o.guest.presenterKeyRef, sessionUntil: p.validUntil }),
          verifier: verified({ context: operation.context, permissions: prepared.capabilities, audience: 'hyperv-direct-trial' }),
          authority: verified(prepared.capabilities), mandatoryApproval: prepared.mandatoryApproval },
      });
      if (authorization.status !== 'issued') return { status: 'rejected' };
      const claimAt = deps.provider.now();
      if (!time(claimAt) || claimAt < evaluatedAt) return { status: 'unavailable' };
      issuanceId = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
      const authorizedUntil = Math.min(authorization.delegation.expiresAt, o.signatureUntil, challengeUntil);
      if (!await deps.store.claim(issuanceId, basis, uvRegistrationId, { id: operation.context.request, digest: o.request.requestDigest,
        challenge: o.request.challenge }, authorizedUntil, claimAt)) return { status: 'rejected' };
      const result = await createInstallationToken(prepared.request, { ...deps.provider, jwt: async () => {
        const jwt = await deps.provider.jwt();
        const at = deps.provider.now();
        if (!time(at) || at < claimAt || at >= authorizedUntil) throw new Error('Issuance proof expired');
        return jwt;
      } });
      if (result.status === 'issued') token = result.token;
      const resultAt = deps.provider.now();
      if (!time(resultAt) || resultAt < claimAt) throw new Error('Clock unavailable');
      if (!await deps.store.result(issuanceId, result.status, result.status === 'issued' ? result.expiresAt : null, resultAt)) {
        throw new Error('Result persistence unavailable');
      }
      if (result.status !== 'issued') return { status: result.status };
      let reason: HypervDirectWithheldReason | undefined;
      if (verifyInstallationTokenScope(verified(scope), result.response, { organizationId: p.organizationId }).status !== 'matched') reason = 'scope-mismatch';
      else if (result.expiresAt <= resultAt || result.expiresAt > claimAt + 3660) reason = 'expiry-out-of-range';
      // Re-read the trusted live environment as well as the database basis. A
      // post-claim logout/stop must not be hidden by an old input snapshot.
      const current = structuredClone(await deps.environment(structuredClone(o)));
      const deliveryAt = deps.provider.now();
      if (!time(deliveryAt) || deliveryAt < resultAt) throw new Error('Clock unavailable');
      if (canonicalJson(ignoringScreenLock(current)) !== canonicalJson(ignoringScreenLock(environment))) reason ??= 'environment-changed';
      if (!reason && !await deps.store.deliver(issuanceId, deliveryAt)) reason = 'basis-changed';
      if (reason) {
        await deps.store.withhold(issuanceId, reason, deliveryAt);
        await revoke();
        return { status: 'withheld' };
      }
      return { status: 'delivered', issuanceId, token: result.token, expiresAt: result.expiresAt };
    } catch {
      try { await revoke(); } catch { /* no provider diagnostics or secrets escape */ }
      return { status: 'unavailable' };
    }
  };
}
