import { describe, expect, it } from 'vitest';
import { evaluatePolicy, type Capability, type DelegationPolicy, type EvaluationInput, type Evidence, type VerifiedRequest } from '../src/domain/policy.js';
import { cliRegistration } from './support/registration.js';

const read = { resource: 'repo:1', operation: 'contents:read' };
const push = { resource: 'repo:1', operation: 'contents:write' };
const workflow = { resource: 'repo:1', operation: 'workflows:write' };
const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const registration = cliRegistration('s1', 'h1', 500);
const request: VerifiedRequest = { id: 'request', delegator: 'h1', workload: 's1', recipient: 's1', binding: registration.binding, expiresAt: 200, grantExpiresAt: 300, effectiveCapabilities: verified([read]) };
function policy(changes: Partial<DelegationPolicy> = {}): DelegationPolicy {
  return { id: 'p1', delegator: 'h1', permissionSetId: 'set1', condition: { kind: 'cli' }, rule: 'Permit', validFrom: 0, validUntil: null, maxGrantDuration: 300, permissions: [read, push], ...changes };
}
function input(policies: readonly DelegationPolicy[] = [policy()], capabilities: readonly Capability[] = [read], changes: Partial<EvaluationInput> = {}): EvaluationInput {
  return { now: 100, request: verified({ ...request, effectiveCapabilities: verified(capabilities) }), registration: verified(registration), policies: verified(policies), mandatoryApproval: verified([workflow]), ...changes };
}
function decision(value: EvaluationInput, expected: string, reason?: string) {
  expect(evaluatePolicy(value)).toMatchObject({ status: 'evaluated', decision: expected, ...(reason ? { reason } : {}) });
}

describe('additive delegation evaluation', () => {
  it('returns exact concrete supporting permissions without unrelated set members', () => {
    expect(evaluatePolicy(input())).toEqual({ status: 'evaluated', decision: 'Permit', reason: 'preapproved', policies: [{ policyId: 'p1', capabilities: [read] }] });
  });
  it('unions independent policies per atom, including approval-required atoms', () => {
    decision(input([policy({ permissions: [read] }), policy({ id: 'p2', permissions: [push], rule: 'ApprovalRequest' })], [read, push]), 'RequireApproval');
  });
  it('prefers Permit over ApprovalRequest without retaining redundant dependencies', () => {
    const approval = policy({ id: 'approval', rule: 'ApprovalRequest' });
    expect(evaluatePolicy(input([approval, policy()]))).toEqual(evaluatePolicy(input()));
  });
  it('cannot bypass provider mandatory approval even with Permit', () => {
    decision(input([policy({ permissions: [workflow] })], [workflow]), 'RequireApproval');
    decision(input([], [workflow]), 'Deny', 'authority-out-of-scope');
  });
  it('denies the whole credential if any atom has no delegation, including implicit permissions', () => {
    decision(input([policy({ permissions: [read] })], [read, push]), 'Deny', 'authority-out-of-scope');
    decision(input([], [read]), 'Deny', 'authority-out-of-scope');
    decision(input([policy({ permissions: [read, { resource: 'repo:2', operation: push.operation }] })], [push]), 'Deny');
  });
  it('selects deterministic sufficient provenance independent of input ordering and duplicates', () => {
    const a = policy({ id: 'a' });
    const b = policy({ id: 'b' });
    expect(evaluatePolicy(input([b, a], [push, read, read]))).toEqual(evaluatePolicy(input([a, b], [read, push])));
    expect(evaluatePolicy(input([b, a]))).toMatchObject({ policies: [{ policyId: 'a', capabilities: [read] }] });
  });
  it('does not retain a selected source when another selected source supports all its atoms', () => {
    const narrow = policy({ id: 'a', permissions: [read] });
    const broad = policy({ id: 'b', permissions: [read, push] });
    expect(evaluatePolicy(input([narrow, broad], [read, push]))).toMatchObject({ policies: [{ policyId: 'b', capabilities: [read, push] }] });
  });
  it('never mutates snapshots', () => {
    const snapshot = input(); const before = structuredClone(snapshot);
    evaluatePolicy(snapshot); expect(snapshot).toEqual(before);
  });
});

describe('owner, session and duration bounds', () => {
  it('binds session-specific policy to the exact verified session, never its label', () => {
    decision(input([policy({ condition: { kind: 'cli-session', sessionId: 's1' } })]), 'Permit');
    decision(input([policy({ condition: { kind: 'cli-session', sessionId: 's2' } })]), 'Deny');
    decision(input([policy({ delegator: 'h2' })]), 'Deny');
  });
  it.each([{ active: false }, { binding: { ...registration.binding, validUntil: 100 } }])('denies inactive registrations %j', changes => {
    decision(input(undefined, undefined, { registration: verified({ ...registration, ...changes }) }), 'Deny', 'session-inactive');
  });
  it.each([{ delegator: 'h2' }, { workload: 'w2' }, { recipient: 'r2' }])('checks every verified binding %j', changes => {
    decision(input(undefined, undefined, { request: verified({ ...request, ...changes }) }), 'Deny', 'session-mismatch');
  });
  it('expires pending requests at the exact boundary', () => {
    decision(input(undefined, undefined, { now: 200 }), 'Deny', 'request-expired');
  });
  it.each([{ validFrom: 101 }, { validUntil: 100 }, { validUntil: 299 }, { maxGrantDuration: 199 }])('does not use insufficient policy bounds %j', changes => {
    decision(input([policy(changes)]), 'Deny', 'authority-out-of-scope');
  });
  it('accepts exact TTL boundaries but nullable expiry never extends grant or session TTL', () => {
    decision(input([policy({ validFrom: 100, validUntil: 300, maxGrantDuration: 200 })]), 'Permit');
    decision(input(undefined, undefined, { registration: verified({ ...registration, binding: { ...registration.binding, validUntil: 299 } }) }), 'Deny');
    decision(input([policy({ validUntil: null, maxGrantDuration: 199 })]), 'Deny');
  });
  it('checks TTL independently per supporting atom rather than borrowing another policy duration', () => {
    decision(input([policy({ permissions: [read] }), policy({ id: 'short', permissions: [push], maxGrantDuration: 199 })], [read, push]), 'Deny');
  });
});

describe('failed evidence is never approval fallback', () => {
  it.each([['request', 'request'], ['registration', 'session'], ['policies', 'policies'], ['mandatoryApproval', 'mandatoryApproval']] as const)('fails closed on %s', (evidence, stage) => {
    expect(evaluatePolicy(input(undefined, undefined, { [evidence]: { status: 'unavailable', reason: 'offline' } }))).toEqual({ status: 'failed', stage, reason: 'offline' });
  });
  it('fails when effective provider capabilities are unavailable', () => {
    expect(evaluatePolicy(input(undefined, undefined, { request: verified({ ...request, effectiveCapabilities: { status: 'unavailable', reason: 'offline' } }) }))).toMatchObject({ status: 'failed', stage: 'effectiveCapabilities' });
  });
  it.each([NaN, Infinity, -Infinity])('fails on invalid clock %s', now => {
    expect(evaluatePolicy(input(undefined, undefined, { now }))).toMatchObject({ status: 'failed', stage: 'input' });
  });
  it('fails on empty scope, invalid TTL, ambiguous IDs and malformed conditions', () => {
    expect(evaluatePolicy(input([], []))).toMatchObject({ status: 'failed', stage: 'input' });
    expect(evaluatePolicy(input([policy({ maxGrantDuration: -1 })]))).toMatchObject({ status: 'failed' });
    expect(evaluatePolicy(input([policy(), policy()]))).toMatchObject({ status: 'failed', stage: 'policies' });
    expect(evaluatePolicy(input([policy({ condition: { kind: 'unknown' } as unknown as DelegationPolicy['condition'] })]))).toMatchObject({ status: 'failed', stage: 'policies' });
  });
});
