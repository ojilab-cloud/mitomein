import { describe, expect, it } from 'vitest';
import { evaluateAuthenticationFreshness, type AuthenticationFreshnessEvidence, type FreshnessLimits, type FreshnessSelection } from '../src/domain/authentication-freshness.js';
import { advanceDaIssuanceTime, createDaIssuanceState, issueDaDelegation, type DaIssuanceChecks, type DaIssueRequest } from '../src/domain/da-issuance.js';
import type { Evidence } from '../src/domain/policy.js';
import { EnvironmentDaIssuer, type CurrentEnvironment, type EnvironmentEvidence, type EnvironmentIssueInput } from '../src/domain/environment-authentication.js';
import { withdrawDaEvidence } from '../src/domain/da-issuance.js';
import { verifyHypervHostEvidence as verifyRawHostEvidence, verifyHypervHostRequestEvidence } from '../src/domain/hyperv-host-evidence.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const permissions = [{ resource: 'repository:1', operation: 'write' }];
const context = { request: 'request', delegator: { kind: 'human' as const, id: 'owner' }, delegatee: 'workload', recipient: 'local', useMode: 'direct' as const };
const request: DaIssueRequest = { context, permissions, ttl: 40, redelegates: false, parentId: null, approvalId: 'approval' };
const requestBinding = (operation = request, presenterKeyRef = 'key') => structuredClone({ operation,
  requestDigest: 'verified-request-digest', challenge: 'verified-challenge', workload: 'workload', presenterKeyRef });
const policy: FreshnessLimits = { attestationMaxAge: 20, uvMaxAge: 50 };
function observations(): AuthenticationFreshnessEvidence {
  return { authentication: { context, actor: 'workload', sessionId: 'session', sessionUntil: 100 },
    attestation: { kind: 'attestation', observedAt: 10, validUntil: 90 }, uv: { kind: 'uv', observedAt: 0, validUntil: 90 } };
}
function initial(environment = false) {
  return createDaIssuanceState({ human: 'owner', maxTtl: 40, now: 10 }, verified({ human: 'owner',
    policies: [{ binding: context, allowsRedelegation: false, policy: { id: 'policy', delegator: 'owner', permissionSetId: 'set',
      condition: environment ? { kind: 'hyperv' as const, target: { kind: 'all-vms' as const, host: 'host' } } : { kind: 'cli' as const }, rule: 'ApprovalRequest' as const, validFrom: 0, validUntil: 100, maxGrantDuration: 40, permissions } }],
    approvals: [{ id: 'approval', context, permissions, validFrom: 0, validUntil: 45, allowsRedelegation: false }] }));
}
function issue(now: number, evidence: Evidence<AuthenticationFreshnessEvidence>, selection: FreshnessSelection | null = null,
  state = initial()) {
  const checks: DaIssuanceChecks = { authentication: evaluateAuthenticationFreshness(now, evidence, policy, selection),
    presenter: verified({ context, presenterKeyRef: 'key', sessionUntil: 100 }),
    verifier: verified({ context, permissions, audience: 'broker' }), authority: verified(permissions), mandatoryApproval: verified([]) };
  return issueDaDelegation(advanceDaIssuanceTime(state, now), request, checks);
}

function environmentInput(): EnvironmentIssueInput {
  const current: CurrentEnvironment = { human: 'owner', host: 'host', loginGeneration: 'login-1', vm: 'vm-1',
    runGeneration: 'run-1', workload: 'workload', presenterKeyRef: 'key', login: 'active', running: true,
    revoked: false, hostRegistered: true, guestRegistrationId: 'guest-registration-1', vmPermissionUntil: 100, loginUntil: 100 };
  const observed = observations();
  const evidence: EnvironmentEvidence = { authentication: observed.authentication,
    attestation: { ...observed.attestation, host: current.host, vm: current.vm, runGeneration: current.runGeneration,
      workload: current.workload, presenterKeyRef: current.presenterKeyRef, requestBinding: requestBinding() },
    uv: { ...observed.uv, mode: 'reusable', human: current.human, host: current.host, loginGeneration: current.loginGeneration } };
  return { request: verified(requestBinding()), evidence: verified(evidence), current: verified(current), policy: verified({ policyId: 'policy', limits: policy, uvMode: 'reusable' }), selection: null,
    checks: { presenter: verified({ context, presenterKeyRef: 'key', sessionUntil: 100 }),
      verifier: verified({ context, permissions, audience: 'broker' }), authority: verified(permissions), mandatoryApproval: verified([]) } };
}
function confirmedEnvironment() {
  const input = environmentInput();
  if (input.evidence.status !== 'verified' || input.current.status !== 'verified') throw new Error('Fixture unavailable');
  return { input, evidence: input.evidence.value, current: input.current.value };
}

describe('current environment and UV scope composed with DA issuance', () => {
  it('authenticates raw host observations before current-state and freshness checks permit DA issuance', async () => {
    const { input, evidence } = confirmedEnvironment();
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey));
    const registered = verified({ host: 'host', publicKey });
    const binding = requestBinding();
    const fields: unknown[] = ['mitomein-hyperv-host-evidence-v1', 'host', binding.requestDigest, binding.challenge,
      'vm-1', 'run-1', 'workload', 'key', 10, 90];
    const sign = async (payload: Uint8Array) => ({ payload,
      signature: new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, new Uint8Array(payload))) });
    // Whitespace is deliberately not JSON.stringify's compact representation.
    const received = await sign(new TextEncoder().encode(JSON.stringify(fields, null, 1)));
    const verifyHypervHostEvidence = verifyHypervHostRequestEvidence;
    const rawBinding = { requestDigest: binding.requestDigest, challenge: binding.challenge,
      workload: binding.workload, presenterKeyRef: binding.presenterKeyRef };
    // The #131 guest trial uses this same low-level verifier without any DA operation.
    expect(await verifyRawHostEvidence(received, registered, verified(rawBinding))).toMatchObject({ status: 'verified',
      value: { requestBinding: rawBinding } });
    const issueObservation = (attestation: Awaited<ReturnType<typeof verifyHypervHostRequestEvidence>>, now = 10) =>
      new EnvironmentDaIssuer(initial(true), () => 'consumed').issue(now, { ...input,
        evidence: attestation.status === 'verified' ? verified({ ...evidence, attestation: attestation.value }) : attestation });
    const authenticated = await verifyHypervHostEvidence(received, registered, verified(binding));
    expect(issueObservation(authenticated).status).toBe('issued');
    expect(issueObservation(authenticated, 30)).toMatchObject({ status: 'rejected', state: { delegations: [] } });
    const changedPayload = received.payload.slice(); changedPayload[changedPayload.length - 1] = 32;
    const changedSignature = received.signature.slice(); changedSignature[0] = changedSignature[0]! ^ 1;
    const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    for (const observation of [
      await verifyHypervHostEvidence({ ...received, payload: changedPayload }, registered, verified(binding)),
      await verifyHypervHostEvidence({ ...received, signature: changedSignature }, registered, verified(binding)),
      await verifyHypervHostEvidence(received, verified({ host: 'host', publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', other.publicKey)) }), verified(binding)),
      await verifyHypervHostEvidence(received, { status: 'unavailable', reason: 'Not registered' }, verified(binding)),
      await verifyHypervHostEvidence(received, registered, { status: 'unavailable', reason: 'Unverified request' }),
      ...await Promise.all(['requestDigest', 'challenge', 'workload', 'presenterKeyRef'].map(field =>
        verifyHypervHostEvidence(received, registered, verified({ ...binding, [field]: 'other' })))),
    ]) {
      expect(observation.status).toBe('unavailable');
      expect(issueObservation(observation)).toMatchObject({ status: 'rejected', state: { delegations: [] } });
    }
    for (const [index, value] of [[1, 'other-host'], [4, 'other-vm'], [5, 'other-run'], [7, 'other-key'],
      [8, 11], [8, -1], [8, 0.5], [8, Number.MAX_SAFE_INTEGER + 1], [8, '10'], [9, 10], [9, 9]] as const) {
      const altered = fields.with(index, value);
      const observation = await verifyHypervHostEvidence(await sign(new TextEncoder().encode(JSON.stringify(altered))), registered, verified(binding));
      expect(issueObservation(observation), `${index}: ${value}`).toMatchObject({ status: 'rejected', state: { delegations: [] } });
    }
    for (const malformed of [fields.slice(0, 9), [...fields, 'extra'], fields.with(0, 'other-domain'), fields.with(4, ''), fields.with(5, null), {}]) {
      expect((await verifyHypervHostEvidence(await sign(new TextEncoder().encode(JSON.stringify(malformed))), registered, verified(binding))).status).toBe('unavailable');
    }
    // v2 only adds the logon after the run. Neither version passes for the other.
    const generation = 'g'.repeat(42) + 'A', v2 = ['mitomein-hyperv-host-evidence-v2', ...fields.slice(1, 6), generation, ...fields.slice(6)];
    const read = async (value: unknown[], version?: 'v2') => verifyHypervHostEvidence(
      await sign(new TextEncoder().encode(JSON.stringify(value))), registered, verified(binding), version);
    expect(await read(v2, 'v2')).toMatchObject({ status: 'verified',
      value: { runGeneration: 'run-1', loginGeneration: generation, observedAt: 10, validUntil: 90 } });
    for (const other of [v2.with(0, fields[0]), v2.toSpliced(6, 1), v2.toSpliced(6, 2, 'workload', generation), ...['B'.repeat(43), generation + '=', '', null].map(g => v2.with(6, g)), fields]) {
      expect((await read(other, 'v2')).status, JSON.stringify(other)).toBe('unavailable');
    }
    expect((await read(v2)).status).toBe('unavailable');
    // Signed malformed UTF-8 must not become a replacement-character VM identity.
    const invalidUtf8 = new Uint8Array([...new TextEncoder().encode(JSON.stringify(fields.with(4, 'X')))]);
    invalidUtf8[invalidUtf8.indexOf(88)] = 255;
    expect((await verifyHypervHostEvidence(await sign(invalidUtf8), registered, verified(binding))).status).toBe('unavailable');
    const mutable = { payload: received.payload.slice(), signature: received.signature.slice() };
    const mutableHost = { host: 'host', publicKey: publicKey.slice() }, mutableBinding = structuredClone(binding);
    const pending = verifyHypervHostEvidence(mutable, verified(mutableHost), verified(mutableBinding));
    mutable.payload.fill(0); mutable.signature.fill(0); mutableHost.publicKey.fill(0); mutableHost.host = 'other'; mutableBinding.challenge = 'other';
    const mutableOperation = { ...mutableBinding.operation, context: { ...mutableBinding.operation.context, request: 'mutated' }, ttl: 1 };
    Object.assign(mutableBinding.operation, mutableOperation);
    const snapshot = await pending;
    expect(issueObservation(snapshot).status).toBe('issued');
    if (snapshot.status !== 'verified') throw new Error('Expected authenticated snapshot');
    // JavaScript callers cannot rewrite the authenticated operation after verification.
    expect(() => Object.assign(snapshot.value.requestBinding.operation.context, { request: 'mutated' })).toThrow(TypeError);
    expect(() => Object.assign(snapshot.value.requestBinding.operation.permissions[0]!, { operation: 'mutated' })).toThrow(TypeError);
    expect(issueObservation(snapshot).status).toBe('issued');
  });
  it('rejects a verified A observation moved to valid B with reusable UV, while B itself issues', async () => {
    const { input, evidence } = confirmedEnvironment();
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const registered = verified({ host: 'host', publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)) });
    const bindingA = { ...requestBinding(), requestDigest: 'digest-A', challenge: 'challenge-A' };
    const b: DaIssueRequest = { ...request, context: { ...context, request: 'request-B' }, ttl: 39 };
    const state = initial(true);
    const stateB = { ...state, approvals: [...state.approvals, { ...state.approvals[0]!, id: 'approval-B', context: b.context }] };
    const requestB = { ...b, approvalId: 'approval-B' };
    const bindingB = { ...bindingA, operation: requestB, requestDigest: 'digest-B', challenge: 'challenge-B' };
    const inputB: EnvironmentIssueInput = { ...input, request: verified(bindingB), evidence: verified({ ...evidence,
      authentication: { ...evidence.authentication, context: b.context } }), checks: { ...input.checks,
      presenter: verified({ context: b.context, presenterKeyRef: 'key', sessionUntil: 100 }),
      verifier: verified({ context: b.context, permissions, audience: 'broker' }) } };
    const observe = async (binding: typeof bindingA) => {
      const payload = new TextEncoder().encode(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
        binding.requestDigest, binding.challenge, 'vm-1', 'run-1', binding.workload, binding.presenterKeyRef, 10, 90]));
      return verifyHypervHostRequestEvidence({ payload, signature: new Uint8Array(await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, payload)) }, registered, verified(binding));
    };
    const a = await observe(bindingA), ownB = await observe(bindingB);
    const issueWith = (attestation: typeof a) => new EnvironmentDaIssuer(stateB, () => { throw new Error('Reusable UV must not consume'); })
      .issue(10, { ...inputB, evidence: attestation.status === 'verified'
        ? verified({ ...evidence, authentication: { ...evidence.authentication, context: b.context }, attestation: attestation.value }) : attestation });
    expect(issueWith(ownB)).toMatchObject({ status: 'issued', delegation: { context: b.context, presenterKeyRef: 'key' } });
    expect(issueWith(a)).toMatchObject({ status: 'rejected', state: { delegations: [] } });
    // Even identical context/digest/challenge cannot hide a different operation.
    const shorterB = { ...requestB, ttl: 38 };
    const shorterBinding = { ...bindingB, operation: shorterB };
    const shorterObservation = await observe(shorterBinding);
    const issueShorter = (attestation: typeof a) => new EnvironmentDaIssuer(stateB, () => 'consumed').issue(10,
      { ...inputB, request: verified(shorterBinding), evidence: attestation.status === 'verified'
        ? verified({ ...evidence, authentication: { ...evidence.authentication, context: b.context }, attestation: attestation.value }) : attestation });
    expect(issueShorter(shorterObservation).status).toBe('issued');
    expect(issueShorter(ownB)).toMatchObject({ status: 'rejected', state: { delegations: [] } });
    for (const field of ['requestDigest', 'challenge'] as const) {
      const changedInput = { ...inputB, request: verified({ ...bindingB, [field]: 'different' }),
        evidence: ownB.status === 'verified' ? verified({ ...evidence,
          authentication: { ...evidence.authentication, context: b.context }, attestation: ownB.value }) : ownB };
      expect(new EnvironmentDaIssuer(stateB, () => 'consumed').issue(10, changedInput))
        .toMatchObject({ status: 'rejected', state: { delegations: [] } });
    }
  });
  it('matches only the selected Policy host and VM/key/registration target, never CLI permissions or names', () => {
    const { input, evidence, current } = confirmedEnvironment();
    const base = initial(true);
    const all = base.policies[0]!;
    const specific = { ...all, policy: { ...all.policy, id: 'specific', condition: { kind: 'hyperv' as const,
      target: { kind: 'vm' as const, host: 'host', vm: 'vm-1', presenterKeyRef: 'key', guestRegistrationId: 'guest-registration-1' } } } };
    const state = { ...base, policies: [all, specific, ...initial().policies.map(p => ({ ...p, policy: { ...p.policy, id: 'cli' } }))] };
    for (const [change, expected] of [
      [{}, ['issued', 'issued']],
      [{ vm: 'vm-2', presenterKeyRef: 'key-2', guestRegistrationId: 'guest-registration-2' }, ['issued', 'rejected']],
      [{ vm: 'new-vm', presenterKeyRef: 'new-key', guestRegistrationId: 'guest-registration-new-vm' }, ['issued', 'rejected']],
      [{ host: 'other-host' }, ['rejected', 'rejected']],
      [{ vm: 'same-name-different-id' }, ['issued', 'rejected']],
      [{ presenterKeyRef: 'replacement-key' }, ['issued', 'rejected']],
      [{ guestRegistrationId: 'reregistered-same-vm-and-key' }, ['issued', 'rejected']],
      [{ guestRegistrationId: '' }, ['rejected', 'rejected']],
      [{ running: false }, ['rejected', 'rejected']],
      [{ revoked: true }, ['rejected', 'rejected']],
      [{ hostRegistered: false }, ['rejected', 'rejected']],
      [{ vmPermissionUntil: 10 }, ['rejected', 'rejected']],
    ] as const) {
      const c = { ...current, ...change };
      for (const [index, policyId] of ['policy', 'specific'].entries()) {
        const i: EnvironmentIssueInput = { ...input, request: verified(requestBinding(request, c.presenterKeyRef)), current: verified(c),
          policy: verified({ policyId, limits: policy, uvMode: 'reusable' }),
          evidence: verified({ ...evidence, attestation: { ...evidence.attestation, host: c.host, vm: c.vm,
            presenterKeyRef: c.presenterKeyRef, requestBinding: requestBinding(request, c.presenterKeyRef) }, uv: { ...evidence.uv, host: c.host } }),
          checks: { ...input.checks, presenter: verified({ context, presenterKeyRef: c.presenterKeyRef, sessionUntil: 100 }) } };
        const result = new EnvironmentDaIssuer(state, () => 'consumed').issue(10, i);
        expect(result.status, `${policyId}: ${JSON.stringify(change)}`).toBe(expected[index]);
        if (result.status === 'issued') expect(result.delegation.policies.map(p => p.policyId)).toEqual([policyId]);
        else expect(result.state.delegations).toHaveLength(0);
      }
    }
    for (const policyId of ['cli', 'unknown']) {
      expect(new EnvironmentDaIssuer(state, () => 'consumed').issue(10,
        { ...input, policy: verified({ policyId, limits: policy, uvMode: 'reusable' }) })).toMatchObject({ status: 'rejected' });
    }
    expect(new EnvironmentDaIssuer(initial(), () => 'consumed').issue(10, input)).toMatchObject({ status: 'rejected' });
    // Old/malformed trusted snapshots cannot omit the active registration even for a wildcard.
    const missingRegistration = structuredClone(current);
    Reflect.deleteProperty(missingRegistration, 'guestRegistrationId');
    expect(new EnvironmentDaIssuer(state, () => 'consumed').issue(10, { ...input, current: verified(missingRegistration) }))
      .toMatchObject({ status: 'rejected', state: { delegations: [] } });
    const missingTargetRegistration = structuredClone(specific);
    Reflect.deleteProperty(missingTargetRegistration.policy.condition.target, 'guestRegistrationId');
    expect(() => createDaIssuanceState({ human: 'owner', maxTtl: 40, now: 10 }, verified({ human: 'owner',
      policies: [missingTargetRegistration], approvals: base.approvals }))).toThrow();
    expect(new EnvironmentDaIssuer({ ...state, policies: [missingTargetRegistration] }, () => 'consumed').issue(10,
      { ...input, policy: verified({ policyId: 'specific', limits: policy, uvMode: 'reusable' }) }))
      .toMatchObject({ status: 'rejected', state: { delegations: [] } });
    const selectedInput = { ...input, policy: verified({ policyId: 'specific', limits: policy, uvMode: 'reusable' as const }) };
    for (const deniedState of [
      withdrawDaEvidence(state, verified({ human: 'owner', reference: { kind: 'policy', id: 'specific' } })),
      { ...state, approvals: [] },
      { ...state, policies: state.policies.map(p => p.policy.id !== 'specific' ? p
        : { ...p, policy: { ...p.policy, permissions: [] } }) },
      { ...state, policies: state.policies.map(p => p.policy.id !== 'specific' ? p
        : { ...p, binding: { ...p.binding, recipient: 'other' } }) },
    ]) {
      expect(new EnvironmentDaIssuer(deniedState, () => 'consumed').issue(10, selectedInput))
        .toMatchObject({ status: 'rejected', state: { delegations: [] } });
    }
    expect(new EnvironmentDaIssuer(state, () => 'consumed').issue(10,
      { ...selectedInput, checks: { ...input.checks, authority: verified([]) } }))
      .toMatchObject({ status: 'rejected', reason: 'scope' });
    // A trusted CLI authentication cannot activate a VM-only Policy in the DA.
    expect(issue(10, verified(observations()), null, base)).toMatchObject({ status: 'rejected', reason: 'policy' });
  });

  it('reuses only UV across permitted VMs, requiring each current VM attestation, key and grant', () => {
    const { input, evidence, current } = confirmedEnvironment();
    const issuer = new EnvironmentDaIssuer(initial(true), () => { throw new Error('Reusable UV must not consume'); });
    expect(issuer.issue(10, input)).toMatchObject({ status: 'issued', delegation: { expiresAt: 30 } });
    const secondVm = { ...current, guestRegistrationId: 'guest-registration-2', vm: 'vm-2', runGeneration: 'run-2', presenterKeyRef: 'key-2', login: 'locked' as const };
    const secondInput: EnvironmentIssueInput = { ...input, request: verified(requestBinding(request, secondVm.presenterKeyRef)), current: verified(secondVm),
      evidence: verified({ ...evidence, attestation: { ...evidence.attestation, vm: secondVm.vm,
        runGeneration: secondVm.runGeneration, presenterKeyRef: secondVm.presenterKeyRef,
        requestBinding: requestBinding(request, secondVm.presenterKeyRef) } }),
      checks: { ...input.checks, presenter: verified({ context, presenterKeyRef: 'key-2', sessionUntil: 100 }) } };
    expect(issuer.issue(10, secondInput)).toMatchObject({ status: 'issued', delegation: { presenterKeyRef: 'key-2' } });
    for (const change of [{ human: 'other' }, { host: 'other' }, { loginGeneration: 'new-login' }, { vm: 'other' },
      { runGeneration: 'restarted-or-migrated' }, { presenterKeyRef: 'other' }, { workload: 'other' },
      { login: 'logged-out' as const }, { running: false }, { revoked: true }, { hostRegistered: false }, { vmPermissionUntil: 10 }]) {
      expect(issuer.issue(10, { ...input, current: verified({ ...current, ...change }) })).toMatchObject({ status: 'rejected' });
    }
    expect(issuer.issue(10, { ...secondInput, evidence: verified(evidence) })).toMatchObject({ status: 'rejected' });
    for (const field of ['current', 'evidence', 'policy', 'request'] as const) {
      expect(issuer.issue(10, { ...input, [field]: { status: 'unavailable', reason: 'Unverified' } })).toMatchObject({ status: 'rejected' });
    }
    const unavailableIssuer = new EnvironmentDaIssuer(initial(true), () => 'consumed');
    expect(unavailableIssuer.issue(11, { ...input, request: { status: 'unavailable', reason: 'Unverified' } }))
      .toMatchObject({ status: 'rejected', state: { now: 11, delegations: [] } });
    expect(unavailableIssuer.issue(10, input)).toMatchObject({ status: 'rejected', state: { now: 11, delegations: [] } });
    const refreshedAttestation = { ...evidence, attestation: { ...evidence.attestation, observedAt: 50 } };
    expect(issuer.issue(50, { ...input, evidence: verified(refreshedAttestation) })).toMatchObject({ status: 'rejected' });
    expect(issuer.snapshot().delegations).toHaveLength(2);
  });

  it('binds per-operation UV to all operation fields and consumes only after Policy and Approval pass', () => {
    const { input, evidence, current } = confirmedEnvironment();
    const operationUv: EnvironmentEvidence['uv'] = { ...evidence.attestation, ...evidence.uv,
      mode: 'operation', id: 'uv-1', operation: request, sessionId: evidence.authentication.sessionId, audience: 'broker' };
    const operationInput: EnvironmentIssueInput = { ...input, policy: verified({ policyId: 'policy', limits: policy, uvMode: 'operation' }),
      evidence: verified({ ...evidence, uv: operationUv }) };
    let consumed = 0;
    const issuer = new EnvironmentDaIssuer(initial(true), () => { consumed++; return 'consumed'; });
    expect(issuer.issue(10, { ...input, policy: operationInput.policy })).toMatchObject({ status: 'rejected' });
    for (const changed of [
      { ...request, context: { ...context, request: 'replay-as-new' } },
      { ...request, context: { ...context, recipient: 'other' } },
      { ...request, permissions: [{ resource: 'repository:2', operation: 'write' }] },
      { ...request, permissions: [{ resource: 'repository:1', operation: 'read' }] },
      { ...request, ttl: 39 }, { ...request, redelegates: true }, { ...request, approvalId: null },
    ]) {
      // Give the changed request its own matching Attestation packet so the
      // rejection still exercises operation UV rather than the new request guard.
      const binding = requestBinding(changed);
      const changedInput: EnvironmentIssueInput = { ...operationInput, request: verified(binding),
        evidence: verified({ ...evidence, attestation: { ...evidence.attestation, requestBinding: structuredClone(binding) }, uv: operationUv }) };
      expect(issuer.issue(10, changedInput)).toMatchObject({ status: 'rejected' });
    }
    for (const changed of [{ vm: 'vm-2' }, { runGeneration: 'run-2' }, { presenterKeyRef: 'key-2' }]) {
      const moved: EnvironmentIssueInput = { ...operationInput, current: verified({ ...current, ...changed }),
        evidence: verified({ ...evidence, attestation: { ...evidence.attestation, ...changed }, uv: operationUv }),
        checks: { ...input.checks, presenter: verified({ context, presenterKeyRef: changed.presenterKeyRef ?? 'key', sessionUntil: 100 }) } };
      expect(issuer.issue(10, moved)).toMatchObject({ status: 'rejected' });
      const binding = requestBinding(request, changed.presenterKeyRef ?? 'key');
      const legitimate = { ...moved, request: verified(binding), policy: input.policy, evidence: verified({ ...evidence,
        attestation: { ...evidence.attestation, ...changed, requestBinding: structuredClone(binding) } }) };
      expect(new EnvironmentDaIssuer(initial(true), () => 'consumed').issue(10, legitimate)).toMatchObject({ status: 'issued' });
    }
    expect(issuer.issue(10, { ...operationInput, evidence: verified({ ...evidence,
      authentication: { ...evidence.authentication, sessionId: 'new-session' }, uv: operationUv }) })).toMatchObject({ status: 'rejected' });
    expect(issuer.issue(10, { ...operationInput, checks: { ...input.checks,
      verifier: verified({ context, permissions, audience: 'other-verifier' }) } })).toMatchObject({ status: 'rejected' });
    const withdrawn = withdrawDaEvidence(initial(true), verified({ human: 'owner', reference: { kind: 'policy', id: 'policy' } }));
    expect(new EnvironmentDaIssuer(withdrawn, () => { consumed++; return 'consumed'; }).issue(10, operationInput))
      .toMatchObject({ status: 'rejected', reason: 'policy' });
    const noApproval = { ...initial(true), approvals: [] };
    expect(new EnvironmentDaIssuer(noApproval, () => { consumed++; return 'consumed'; }).issue(10, operationInput))
      .toMatchObject({ status: 'rejected', reason: 'approval' });
    expect(consumed).toBe(0);
    expect(issuer.issue(10, operationInput)).toMatchObject({ status: 'issued' });
    expect(consumed).toBe(1);
  });

  it('serializes same-proof contenders and never issues after an unknown consumption result', async () => {
    const { input, evidence } = confirmedEnvironment();
    const once: EnvironmentIssueInput = { ...input, policy: verified({ policyId: 'policy', limits: policy, uvMode: 'operation' }),
      evidence: verified({ ...evidence, uv: { ...evidence.attestation, ...evidence.uv, mode: 'operation', id: 'uv-1',
        operation: request, sessionId: evidence.authentication.sessionId, audience: 'broker' } }) };
    const issuer = new EnvironmentDaIssuer(initial(true), () => 'consumed');
    const results = await Promise.all(Array.from({ length: 8 }, () => Promise.resolve().then(() => issuer.issue(10, once))));
    expect(results.filter(r => r.status === 'issued')).toHaveLength(1);
    expect(issuer.snapshot().delegations).toHaveLength(1);
    for (const result of ['unknown', 'already-used', 'throw'] as const) {
      let attempts = 0;
      const uncertain = new EnvironmentDaIssuer(initial(true), () => { attempts++; if (result === 'throw') throw new Error('Lost result'); return result; });
      expect(uncertain.issue(10, once)).toMatchObject({ status: 'rejected' });
      expect(uncertain.issue(10, once)).toMatchObject({ status: 'rejected' });
      expect(attempts).toBe(1);
      expect(uncertain.snapshot().delegations).toHaveLength(0);
    }
  });
});

describe('independent authentication freshness composed with DA issuance', () => {
  it('refreshes only the observed factor, preserving approval and earlier delegations', () => {
    const evidence = observations();
    const first = issue(10, verified(evidence));
    expect(first.status).toBe('issued');
    if (first.status !== 'issued') throw new Error('Expected first issuance');
    expect(first.delegation.expiresAt).toBe(30);
    const before = structuredClone(first.state);
    const attestationRefreshed = { ...evidence, attestation: { ...evidence.attestation, observedAt: 40 } };
    const second = issue(40, verified(attestationRefreshed), null, first.state);
    expect(second.status).toBe('issued');
    if (second.status !== 'issued') throw new Error('Expected second issuance');
    expect(second.delegation.expiresAt).toBe(45);
    expect(second.state.approvals).toEqual(before.approvals);
    expect(second.state.delegations[0]).toEqual(first.delegation);
    expect(first.state).toEqual(before);
    expect(issue(50, verified({ ...attestationRefreshed, attestation: { ...attestationRefreshed.attestation, observedAt: 50 } })))
      .toMatchObject({ status: 'rejected', reason: 'unavailable' });
    const uvRefreshed = { ...evidence, uv: { ...evidence.uv, observedAt: 29 } };
    const third = issue(29, verified(uvRefreshed));
    expect(third).toMatchObject({ status: 'issued', delegation: { expiresAt: 30 } });
    expect(issue(30, verified(uvRefreshed))).toMatchObject({ status: 'rejected', reason: 'unavailable' });
    expect(issue(45, verified({ ...attestationRefreshed, uv: { ...evidence.uv, observedAt: 44 } })))
      .toMatchObject({ status: 'rejected', reason: 'approval' });
  });

  it('allows selection only to tighten Policy, with absence retaining both Policy limits', () => {
    for (const selection of [null, {}, { attestationMaxAge: 200 }, { uvMaxAge: 500 }]) {
      expect(issue(10, verified(observations()), selection)).toMatchObject({ status: 'issued', delegation: { expiresAt: 30 } });
    }
    expect(issue(10, verified(observations()), { attestationMaxAge: 5 }))
      .toMatchObject({ status: 'issued', delegation: { expiresAt: 15 } });
    expect(issue(10, verified(observations()), { uvMaxAge: 12 }))
      .toMatchObject({ status: 'issued', delegation: { expiresAt: 12 } });
    for (const invalid of [0, -1, 1.5, NaN, Infinity, undefined, null]) {
      for (const field of ['attestationMaxAge', 'uvMaxAge'] as const) {
        const selection: FreshnessSelection = {};
        Object.assign(selection, { [field]: invalid });
        expect(issue(10, verified(observations()), selection)).toMatchObject({ status: 'rejected' });
      }
      if (typeof invalid === 'number') {
        expect(evaluateAuthenticationFreshness(10, verified(observations()), { ...policy, attestationMaxAge: invalid }, null).status).toBe('unavailable');
      }
    }
  });

  it('requires verified applicable evidence and rejects future, expired and unrepresentable time bounds', () => {
    expect(issue(10, { status: 'unavailable', reason: 'UV missing or applicability unconfirmed' })).toMatchObject({ status: 'rejected' });
    const evidence = observations();
    for (const attestation of [
      { ...evidence.attestation, observedAt: 11 }, { ...evidence.attestation, validUntil: 10 },
      { ...evidence.attestation, observedAt: NaN }, { ...evidence.attestation, validUntil: Infinity },
    ]) expect(issue(10, verified({ ...evidence, attestation }))).toMatchObject({ status: 'rejected' });
    expect(evaluateAuthenticationFreshness(Number.MAX_SAFE_INTEGER - 1, verified({ ...evidence,
      attestation: { ...evidence.attestation, observedAt: Number.MAX_SAFE_INTEGER - 1, validUntil: Number.MAX_SAFE_INTEGER } }), policy, null).status).toBe('unavailable');
    expect(issue(10, verified({ ...evidence, authentication: { ...evidence.authentication, sessionUntil: 10 } }))).toMatchObject({ status: 'rejected' });
    expect(issue(10, verified({ ...evidence, uv: { ...evidence.uv, validUntil: 11 } })))
      .toMatchObject({ status: 'issued', delegation: { expiresAt: 11 } });
  });
});
