import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { inspectAssertion, signAssertion } from './support/da-wire.js';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { validDaAssertion, createDaAssertionSigner, verifyOffline, type Assertion, type SignedAssertion } from '../src/domain/da-assertion.js';
import { createDaExchangeVerifier, daExchangeProofBytes, type DaExchangeConfig, type DaExchangeLedger,
  type DaExchangeRequest, type DaPresentation, type DaProviderResult } from '../src/domain/da-exchange.js';
import { createDaIssuanceState, issueDaDelegation, type DaContext, type DaIssuanceChecks } from '../src/domain/da-issuance.js';
import { SqliteExchangeLedger } from './support/da-exchange-ledger.js';

const read = { resource: 'repository:1', operation: 'read' };
const write = { resource: 'repository:1', operation: 'write' };
const keys = () => crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
const cleanup: (() => void)[] = [];
afterEach(() => { for (const close of cleanup.splice(0).reverse()) close(); vi.restoreAllMocks(); });

async function fixture(mode: 'direct' | 'proxy' = 'direct') {
  const directory = mkdtempSync(join(tmpdir(), 'mitomein-exchange-'));
  const path = join(directory, 'exchange.sqlite');
  cleanup.push(() => rmSync(directory, { recursive: true, force: true }));
  const ledger = new SqliteExchangeLedger(path);
  cleanup.push(() => ledger.close());
  const da = await keys();
  const presenter = await keys();
  const jwk = await crypto.subtle.exportKey('jwk', presenter.publicKey) as Record<string, unknown>;
  const context: DaContext = { request: 'original-request', delegator: { kind: 'human', id: 'owner' }, delegatee: 'workload',
    recipient: mode === 'direct' ? 'workload' : 'proxy', useMode: mode };
  const state = createDaIssuanceState({ human: 'owner', maxTtl: 20, now: 10 }, { status: 'verified', value: { human: 'owner', approvals: [],
    policies: [{ binding: context, allowsRedelegation: false, policy: { id: 'policy', delegator: 'owner', permissionSetId: 'set',
      condition: { kind: 'cli' }, rule: 'Permit', validFrom: 0, validUntil: 30, maxGrantDuration: 20, permissions: [read, write] } }] } });
  const checks: DaIssuanceChecks = {
    authentication: { status: 'verified', value: { context, actor: 'workload', sessionId: 'session', sessionUntil: 30 } },
    verifier: { status: 'verified', value: { context, permissions: [read, write], audience: 'verifier' } },
    presenter: { status: 'verified', value: { context, presenterKeyRef: await jwkThumbprint(jwk), sessionUntil: 30 } },
    authority: { status: 'verified', value: [read, write] }, mandatoryApproval: { status: 'verified', value: [] },
  };
  const result = issueDaDelegation(state, { context, permissions: [read, write], ttl: 20, redelegates: false, parentId: null, approvalId: null }, checks);
  if (result.status !== 'issued') throw new Error('Expected issuance');
  const signed = await createDaAssertionSigner({ issuer: 'instance-da', kid: 'configured-da-key', privateKey: da.privateKey,
    readDelegation: async id => result.state.delegations.find(d => d.id === id) ?? null })(result.delegation.id);
  if (!signed) throw new Error('Expected committed assertion');
  const assertion = inspectAssertion(signed);
  // Verifier rejection cases deliberately use a synthetic, trusted-key signature.
  // This bypasses issuance only for adversarial verifier inputs, never DA signing.
  const sign = async (a: Assertion = assertion): Promise<SignedAssertion> => signAssertion(a, da.privateKey);
  const request: DaExchangeRequest = { audience: 'verifier', delegatee: 'workload', recipient: assertion.delegation.context.recipient,
    useMode: mode, permissions: [read], expiresAt: 25 };
  const clock = { now: 10 };
  const issue = vi.fn(async (): Promise<DaProviderResult<string>> => ({ value: 'synthetic-credential',
    observed: { status: 'verified', value: { permissions: [read], expiresAt: 25 } } }));
  const prepare = vi.fn<DaExchangeConfig<string>['prepare']>(async r => ({ status: 'verified', value: {
    permissions: r.permissions, expiresAt: r.expiresAt, issue } }));
  const config: DaExchangeConfig<string> = { trusted: { issuer: 'instance-da', keys: [{ kid: 'configured-da-key', publicKey: da.publicKey }] }, audience: 'verifier',
    recipient: request.recipient, useMode: mode, ceiling: [read], expiresAt: 28, nonceTtl: 5, now: () => clock.now, ledger, prepare };
  const verifier = createDaExchangeVerifier(config);
  const presentation = async (r = request, s = signed, nonce?: string, pair = presenter): Promise<DaPresentation> => {
    const n = nonce ?? (await verifier.challenge()).nonce;
    return { signed: s, nonce: n, request: r, presenterJwk: await crypto.subtle.exportKey('jwk', pair.publicKey) as Record<string, unknown>,
      proof: await crypto.subtle.sign('ML-DSA-65', pair.privateKey, daExchangeProofBytes(s, n, r)) };
  };
  return { directory, path, ledger, da, presenter, jwk, signed, assertion, sign, request, clock, issue, prepare, config, verifier, presentation };
}

describe('independent DA single exchange verifier', () => {
  it.each(['direct', 'proxy'] as const)('exchanges %s while disconnected, with narrowed permissions and deadline', async mode => {
    const f = await fixture(mode);
    const p = await f.presentation();
    const network = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('DA disconnected'));
    expect(await f.verifier.exchange(p)).toEqual({ status: 'issued', value: 'synthetic-credential' });
    expect(f.prepare).toHaveBeenCalledWith(f.request);
    expect(f.issue).toHaveBeenCalledTimes(1);
    expect(network).not.toHaveBeenCalled();
    expect(f.assertion.delegation.expiresAt).toBe(30);
    expect(f.ledger.db.prepare('SELECT issuer, delegation_id FROM exchange_claims').all()).toEqual([{ issuer: 'instance-da', delegation_id: 'delegation-0' }]);
  });

  it('snapshots trust inputs; only a newly configured verifier observes a supplied stop', async () => {
    const f = await fixture();
    const key = { ...f.config.trusted.keys[0]! };
    const keys = [key];
    const trusted = { issuer: f.config.trusted.issuer, keys };
    const verifier = createDaExchangeVerifier({ ...f.config, trusted });
    Object.assign(key, { kid: 'changed-after-construction' });
    keys.splice(0);
    const stopped = createDaExchangeVerifier({ ...f.config, trusted });
    Object.assign(trusted, { issuer: 'changed-after-construction' });
    const p = await f.presentation();
    expect(await stopped.exchange(p)).toEqual({ status: 'rejected', reason: 'binding' });
    expect(f.issue).not.toHaveBeenCalled();
    expect(await verifier.exchange(p)).toMatchObject({ status: 'issued' });
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it('allows exactly one of eight concurrent exchanges and rejects fresh proofs/nonces after reopening storage', async () => {
    const f = await fixture();
    const presentations = await Promise.all(Array.from({ length: 8 }, () => f.presentation()));
    const outcomes = await Promise.all(presentations.map(p => f.verifier.exchange(p)));
    expect(outcomes.filter(o => o.status === 'issued')).toHaveLength(1);
    expect(outcomes.filter(o => o.status === 'rejected' && o.reason === 'used')).toHaveLength(7);
    const reopened = new SqliteExchangeLedger(f.path);
    cleanup.push(() => reopened.close());
    const verifier = createDaExchangeVerifier({ ...f.config, ledger: reopened });
    expect(await verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
    expect(await verifier.exchange(presentations[0]!)).toEqual({ status: 'rejected', reason: 'used' });
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it.each(['audience', 'delegatee', 'recipient', 'useMode'] as const)('rejects request %s substitution even with a fresh proof', async field => {
    const f = await fixture();
    const changed = { ...f.request, [field]: field === 'useMode' ? 'proxy' : 'other' } as DaExchangeRequest;
    expect(await f.verifier.exchange(await f.presentation(changed))).toMatchObject({ status: 'rejected' });
    expect(f.prepare).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
  });

  it('rejects a valid proof by a key other than the DA-bound presenter', async () => {
    const f = await fixture();
    const claim = vi.spyOn(f.ledger, 'claim');
    const other = await keys();
    expect(await f.verifier.exchange(await f.presentation(f.request, f.signed, undefined, other)))
      .toEqual({ status: 'rejected', reason: 'binding' });
    expect(claim).not.toHaveBeenCalled();
    expect(f.prepare).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
  });

  it.each(['audience', 'recipient', 'useMode'] as const)('checks verifier %s independently of DA and presenter signatures', async field => {
    const f = await fixture();
    const claim = vi.spyOn(f.ledger, 'claim');
    const value = field === 'useMode' ? 'proxy' : 'other';
    const request = { ...f.request, [field]: value } as DaExchangeRequest;
    const assertion: Assertion = field === 'audience' ? { ...f.assertion, delegation: { ...f.assertion.delegation, audience: value } }
      : { ...f.assertion, delegation: { ...f.assertion.delegation,
        context: { ...f.assertion.delegation.context, [field]: value } } } as Assertion;
    const signed = await f.sign(assertion);
    const p = await f.presentation(request, signed);
    expect(await f.verifier.exchange(p)).toEqual({ status: 'rejected', reason: 'binding' });
    expect(claim).not.toHaveBeenCalled();
    expect(f.prepare).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
    const matching = createDaExchangeVerifier({ ...f.config, [field]: value } as DaExchangeConfig<string>);
    const nonce = (await matching.challenge()).nonce;
    expect(await matching.exchange(await f.presentation(request, signed, nonce))).toMatchObject({ status: 'issued' });
  });

  it.each(['request', 'nonce', 'assertion', 'key', 'signature'] as const)('rejects proof %s substitution without burning a valid challenge', async field => {
    const f = await fixture();
    const p = await f.presentation();
    const altered: DaPresentation = field === 'request' ? { ...p, request: { ...p.request, expiresAt: 24 } }
      : field === 'nonce' ? { ...p, nonce: (await f.verifier.challenge()).nonce }
      : field === 'assertion' ? { ...p, signed: await f.sign({ ...f.assertion, delegation: { ...f.assertion.delegation, id: 'd2' } }) }
      : field === 'key' ? { ...p, presenterJwk: await crypto.subtle.exportKey('jwk', (await keys()).publicKey) as Record<string, unknown> }
      : { ...p, proof: new ArrayBuffer(3309) };
    expect(await f.verifier.exchange(altered)).toMatchObject({ status: 'rejected' });
    expect(f.issue).not.toHaveBeenCalled();
    expect(await f.verifier.exchange(p)).toMatchObject({ status: 'issued' });
  });

  it('rejects damaged assertions, untrusted issuers/keys, private presenter material and other algorithms', async () => {
    const f = await fixture();
    const p = await f.presentation();
    const ed = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair;
    const cases = [
      { ...p, signed: `${p.signed.slice(0, -1)}!` },
      { ...p, signed: await f.sign({ ...f.assertion, issuer: 'other-da' }) },
      { ...p, presenterJwk: { ...p.presenterJwk, priv: 'forbidden' } },
      { ...p, presenterJwk: await crypto.subtle.exportKey('jwk', ed.publicKey) as Record<string, unknown> },
    ];
    for (const changed of cases) expect(await f.verifier.exchange(changed)).toMatchObject({ status: 'rejected' });
    for (const publicKey of [(await keys()).publicKey, ed.publicKey, f.da.privateKey]) {
      expect(await createDaExchangeVerifier({ ...f.config, trusted: { ...f.config.trusted, keys: [{ kid: 'configured-da-key', publicKey }] } }).exchange(p)).toMatchObject({ status: 'rejected' });
    }
    expect(f.issue).not.toHaveBeenCalled();
  });

  it.each([
    { permissions: [write] },
    { permissions: [{ resource: 'repository:2', operation: 'read' }] },
    { permissions: [] },
    { expiresAt: 29 },
    { expiresAt: 31 },
  ])('rejects exceeding either independent ceiling or deadline: %j', async change => {
    const f = await fixture();
    expect(await f.verifier.exchange(await f.presentation({ ...f.request, ...change }))).toMatchObject({ status: 'rejected' });
    expect(f.prepare).not.toHaveBeenCalled();
  });

  it('rejects delegation scope overflow even when the local ceiling permits it', async () => {
    const f = await fixture();
    const signed = await f.sign({ ...f.assertion, delegation: { ...f.assertion.delegation, permissions: [read] } });
    const verifier = createDaExchangeVerifier({ ...f.config, ceiling: [read, write] });
    expect(await verifier.exchange(await f.presentation({ ...f.request, permissions: [write] }, signed))).toEqual({ status: 'rejected', reason: 'scope' });
    expect(f.issue).not.toHaveBeenCalled();
  });

  it.each([9, 15, 25, 28, 30, NaN, Infinity])('rejects invalid or expired nonce/request/delegation time %s', async now => {
    const f = await fixture();
    const p = await f.presentation();
    f.clock.now = now;
    expect(await f.verifier.exchange(p)).toMatchObject({ status: 'rejected' });
    expect(f.issue).not.toHaveBeenCalled();
  });

  it('requires a verifier-created nonce bound to its audience and rejects nonce reuse across delegations', async () => {
    const f = await fixture();
    for (const nonce of ['never-created', crypto.randomUUID()]) {
      expect(await f.verifier.exchange(await f.presentation(f.request, f.signed, nonce))).toEqual({ status: 'rejected', reason: 'used' });
    }
    const wrongAudience = crypto.randomUUID();
    await f.ledger.create(wrongAudience, 'other-verifier', 10, 15);
    expect(await f.verifier.exchange(await f.presentation(f.request, f.signed, wrongAudience))).toEqual({ status: 'rejected', reason: 'used' });
    const p = await f.presentation();
    expect(await f.verifier.exchange(p)).toMatchObject({ status: 'issued' });
    const signed = await f.sign({ ...f.assertion, delegation: { ...f.assertion.delegation, id: 'd2' } });
    expect(await f.verifier.exchange(await f.presentation(f.request, signed, p.nonce))).toEqual({ status: 'rejected', reason: 'used' });
    expect(await f.verifier.exchange(await f.presentation(f.request, signed))).toMatchObject({ status: 'issued' });
    expect(f.issue).toHaveBeenCalledTimes(2);
  });

  it('rejects a nonempty Provider plan strictly narrower than the requested rights', async () => {
    const f = await fixture();
    const claim = vi.spyOn(f.ledger, 'claim');
    const verifier = createDaExchangeVerifier({ ...f.config, ceiling: [read, write] });
    f.prepare.mockResolvedValue({ status: 'verified', value: { permissions: [read], expiresAt: 25, issue: f.issue } });
    expect(await verifier.exchange(await f.presentation({ ...f.request, permissions: [read, write] })))
      .toEqual({ status: 'rejected', reason: 'unenforceable' });
    expect(f.prepare).toHaveBeenCalledTimes(1);
    expect(claim).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
  });

  it.each(['unavailable', 'extra-rights', 'extended-deadline'] as const)('never issues an unenforceable Provider plan: %s', async failure => {
    const f = await fixture();
    f.prepare.mockImplementation(async r => failure === 'unavailable' ? { status: 'unavailable', reason: 'Cannot enforce deadline' }
      : { status: 'verified', value: { permissions: failure === 'extra-rights' ? [read, write] : r.permissions,
        expiresAt: failure === 'extended-deadline' ? 26 : r.expiresAt, issue: f.issue } });
    const p = await f.presentation();
    expect(await f.verifier.exchange(p)).toEqual({ status: 'rejected', reason: 'unenforceable' });
    expect(f.issue).not.toHaveBeenCalled();
    expect(f.ledger.db.prepare('SELECT * FROM exchange_claims').all()).toHaveLength(0);
  });

  it.each([
    'issuer', 'delegation.audience', 'delegation.presenterKeyRef', 'delegation.id', 'delegation.context.request',
    'delegation.context.delegator.id', 'delegation.context.delegatee', 'delegation.context.recipient',
    'delegation.parentId', 'delegation.approvalId', 'delegation.policies.0.policyId',
    'delegation.permissions.0.resource', 'delegation.permissions.0.operation',
    'delegation.policies.0.capabilities.0.resource', 'delegation.policies.0.capabilities.0.operation',
  ])('fails closed on non-primitive signed identifier %s before claiming or issuing', async path => {
    const f = await fixture();
    const claim = vi.spyOn(f.ledger, 'claim');
    for (const value of [{ id: 'unexpected' }, ['unexpected'], 42, true, new String('unexpected'), new Number(42)]) {
      const assertion = structuredClone(f.assertion);
      const parts = path.split('.');
      let target = assertion as unknown as Record<string, unknown>;
      for (const part of parts.slice(0, -1)) target = target[part] as Record<string, unknown>;
      target[parts.at(-1)!] = value;
      // Boxed values cannot cross JSON as objects: the signing boundary rejects
      // them, while ordinary malformed JSON values are rejected by the verifier.
      expect(validDaAssertion(assertion)).toBe(false);
      if (value instanceof String || value instanceof Number) continue;
      const signed = await signAssertion(assertion, f.da.privateKey);
      const nonce = (await f.verifier.challenge()).nonce;
      const proof = await crypto.subtle.sign('ML-DSA-65', f.presenter.privateKey, daExchangeProofBytes(signed, nonce, f.request));
      expect(await verifyOffline(signed, f.config.trusted, { ...f.request,
        presenterKeyRef: f.assertion.delegation.presenterKeyRef, permissions: assertion.delegation.permissions }, 10)).toBe(false);
      expect(await f.verifier.exchange({ signed, nonce, proof, request: f.request, presenterJwk: f.jwk }))
        .toEqual({ status: 'rejected', reason: 'binding' });
    }
    expect(claim).not.toHaveBeenCalled();
    expect(f.prepare).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
  });

  it.each(['audience', 'delegatee', 'recipient', 'nonce'] as const)('fails closed on non-primitive presentation %s', async field => {
    const f = await fixture();
    const claim = vi.spyOn(f.ledger, 'claim');
    const p = await f.presentation();
    const original = field === 'nonce' ? p.nonce : p.request[field];
    for (const value of [{ id: original }, new String(original), new Number(42)]) {
      const bad = field === 'nonce' ? { ...p, nonce: value }
        : { ...p, request: { ...p.request, [field]: value } };
      expect(await f.verifier.exchange(bad as unknown as DaPresentation)).toEqual({ status: 'rejected', reason: 'binding' });
    }
    expect(claim).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
  });

  it('contains malformed structures and uncloneable inputs within the failure result', async () => {
    const f = await fixture();
    const claim = vi.spyOn(f.ledger, 'claim');
    for (const p of [null, {}, { signed: null }, { request: () => undefined }]) {
      expect(await f.verifier.exchange(p as unknown as DaPresentation)).toEqual({ status: 'unavailable' });
    }
    expect(claim).not.toHaveBeenCalled();
    expect(f.issue).not.toHaveBeenCalled();
  });

  it('rechecks time at claim and after storage latency', async () => {
    const f = await fixture();
    f.prepare.mockImplementationOnce(async r => { f.clock.now = 25; return { status: 'verified', value: { permissions: r.permissions, expiresAt: r.expiresAt, issue: f.issue } }; });
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'expiry' });
    expect(f.ledger.db.prepare('SELECT * FROM exchange_claims').all()).toHaveLength(0);
    f.clock.now = 10;
    const slowLedger: DaExchangeLedger = { create: (...args) => f.ledger.create(...args), claim: async input => {
      const claimed = await f.ledger.claim(input); f.clock.now = 25; return claimed;
    } };
    expect(await createDaExchangeVerifier({ ...f.config, ledger: slowLedger }).exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'expiry' });
    expect(f.issue).not.toHaveBeenCalled();
    expect(f.ledger.db.prepare('SELECT * FROM exchange_claims').all()).toHaveLength(1);
  });

  it('checks nonce lifetime using the new time after Provider preparation', async () => {
    const f = await fixture();
    const p = await f.presentation();
    f.prepare.mockImplementationOnce(async r => { f.clock.now = 15; return { status: 'verified', value: { permissions: r.permissions, expiresAt: r.expiresAt, issue: f.issue } }; });
    expect(await f.verifier.exchange(p)).toEqual({ status: 'rejected', reason: 'used' });
    expect(f.issue).not.toHaveBeenCalled();
    expect(f.ledger.db.prepare('SELECT * FROM exchange_claims').all()).toHaveLength(0);
    expect(await f.verifier.exchange(await f.presentation())).toMatchObject({ status: 'issued' });
  });

  it('permits retry after preparation fails, but never calls issuance before a confirmed claim', async () => {
    const f = await fixture();
    const p = await f.presentation();
    f.prepare.mockRejectedValueOnce(new Error('Cannot resolve effective rights'));
    expect(await f.verifier.exchange(p)).toEqual({ status: 'unavailable' });
    expect(f.issue).not.toHaveBeenCalled();
    expect(f.ledger.db.prepare('SELECT * FROM exchange_claims').all()).toHaveLength(0);
    expect(await f.verifier.exchange(p)).toMatchObject({ status: 'issued' });
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it('keeps snapshots across awaits and does not pass caller mutation to the adapter', async () => {
    const f = await fixture();
    const p = await f.presentation();
    const promise = f.verifier.exchange(p);
    Object.assign(p.request, { recipient: 'attacker', permissions: [write], expiresAt: 100 });
    Object.assign(p, { signed: 'attacker-input' });
    expect(await promise).toMatchObject({ status: 'issued' });
    expect(f.prepare).toHaveBeenCalledWith({ audience: 'verifier', delegatee: 'workload', recipient: 'workload', useMode: 'direct', permissions: [read], expiresAt: 25 });
    expect(f.ledger.db.prepare('SELECT delegation_id FROM exchange_claims').all()).toEqual([{ delegation_id: 'delegation-0' }]);
  });

  it.each([
    { permissions: [read, write], expiresAt: 25 },
    { permissions: [{ resource: 'repository:2', operation: 'read' }], expiresAt: 25 },
    { permissions: [], expiresAt: 25 },
    { permissions: [read], expiresAt: 26 },
    { permissions: [read], expiresAt: 24 },
    { permissions: [read], expiresAt: NaN },
    { permissions: [read], expiresAt: new Number(25) },
    { permissions: [{ resource: new String('repository:1'), operation: 'read' }], expiresAt: 25 },
  ])('withholds mismatched or malformed actual Provider result %j and confirms cleanup', async actual => {
    const f = await fixture();
    const revoke = vi.fn(async () => 'confirmed' as const);
    f.issue.mockResolvedValue({ value: 'secret', observed: { status: 'verified', value: actual }, revoke } as unknown as DaProviderResult<string>);
    const p = await f.presentation();
    expect(await f.verifier.exchange(p)).toEqual({ status: 'withheld', reason: 'provider-result', revocation: 'confirmed' });
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(await f.verifier.exchange(p)).toEqual({ status: 'rejected', reason: 'used' });
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it.each(['unavailable', 'null', 'missing', 'throws', 'unknown', 'no-revoke'] as const)('contains unknown observations and cleanup failures: %s', async failure => {
    const f = await fixture();
    const revoke = vi.fn(async () => {
      if (failure === 'throws') throw new Error('secret');
      return 'unknown' as const;
    });
    const observed = failure === 'null' ? null : failure === 'missing' ? { status: 'verified', value: {} }
      : { status: 'unavailable', reason: 'secret' };
    f.issue.mockResolvedValue({ value: 'secret', observed, ...(failure === 'no-revoke' ? {} : { revoke }) } as unknown as DaProviderResult<string>);
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'withheld', reason: 'provider-result',
      revocation: failure === 'no-revoke' ? 'not-attempted' : 'unknown' });
    expect(revoke).toHaveBeenCalledTimes(failure === 'no-revoke' ? 0 : 1);
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it.each([9, 25, 30, NaN, Infinity])('rechecks the clock after issuing and withholds at %s', async now => {
    const f = await fixture();
    const revoke = vi.fn(async () => 'confirmed' as const);
    f.issue.mockImplementation(async () => {
      f.clock.now = now;
      return { value: 'secret', observed: { status: 'verified', value: { permissions: [read], expiresAt: 25 } }, revoke };
    });
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'withheld', reason: 'expiry', revocation: 'confirmed' });
    f.clock.now = 10;
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it('rejects clock rollback from the issuance-time reading even if it remains after claim time', async () => {
    const f = await fixture();
    const revoke = vi.fn(async () => 'confirmed' as const);
    const slowLedger: DaExchangeLedger = { create: (...args) => f.ledger.create(...args), claim: async input => {
      const claimed = await f.ledger.claim(input);
      f.clock.now = 15;
      return claimed;
    } };
    f.issue.mockImplementation(async () => {
      f.clock.now = 12;
      return { value: 'secret', observed: { status: 'verified', value: { permissions: [read], expiresAt: 25 } }, revoke };
    });
    const verifier = createDaExchangeVerifier({ ...f.config, ledger: slowLedger });
    const p = await f.presentation();
    expect(await verifier.exchange(p)).toEqual({ status: 'withheld', reason: 'expiry', revocation: 'confirmed' });
    expect(f.ledger.db.prepare('SELECT claimed_at FROM exchange_claims').all()).toEqual([{ claimed_at: 10 }]);
    f.clock.now = 10;
    expect(await f.verifier.exchange(p)).toEqual({ status: 'rejected', reason: 'used' });
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(f.issue).toHaveBeenCalledTimes(1);
  });

  it('bounds cleanup waiting without releasing the claim or leaking the withheld value', async () => {
    const f = await fixture();
    const p = await f.presentation();
    let started!: () => void;
    const revoking = new Promise<void>(resolve => { started = resolve; });
    const revoke = vi.fn(() => { started(); return new Promise<'confirmed'>(() => {}); });
    f.issue.mockResolvedValue({ value: 'secret', observed: { status: 'unavailable', reason: 'secret' }, revoke });
    vi.useFakeTimers();
    try {
      const result = f.verifier.exchange(p);
      await revoking;
      await vi.advanceTimersByTimeAsync(5000);
      expect(await result).toEqual({ status: 'withheld', reason: 'provider-result', revocation: 'unknown' });
      expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
      expect(f.issue).toHaveBeenCalledTimes(1);
    } finally { vi.useRealTimers(); }
  });

  it.each(['rights', 'deadline'] as const)('compares actual %s to the plan snapshot when issue mutates the shared plan', async field => {
    const f = await fixture();
    const permissions = [read];
    const plan = { permissions, expiresAt: 25, issue: f.issue };
    const revoke = vi.fn(async () => 'confirmed' as const);
    f.prepare.mockResolvedValue({ status: 'verified', value: plan });
    f.issue.mockImplementation(async () => {
      if (field === 'rights') permissions.push(write);
      else plan.expiresAt = 26;
      return { value: 'secret', observed: { status: 'verified', value: { permissions, expiresAt: plan.expiresAt } }, revoke };
    });
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'withheld', reason: 'provider-result', revocation: 'confirmed' });
    expect(revoke).toHaveBeenCalledTimes(1);
  });

  it('never retries after a Provider failure, lost response, or uncertain claim', async () => {
    const f = await fixture();
    f.issue.mockRejectedValueOnce(new Error('Provider may have issued: secret must not escape'));
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'outcome-unknown', revocation: 'not-attempted' });
    expect(await f.verifier.exchange(await f.presentation())).toEqual({ status: 'rejected', reason: 'used' });
    expect(f.issue).toHaveBeenCalledTimes(1);
    const signed = await f.sign({ ...f.assertion, delegation: { ...f.assertion.delegation, id: 'd2' } });
    const uncertain: DaExchangeLedger = { create: (...args) => f.ledger.create(...args), claim: async input => {
      await f.ledger.claim(input); throw new Error('Claim response lost');
    } };
    expect(await createDaExchangeVerifier({ ...f.config, ledger: uncertain }).exchange(await f.presentation(f.request, signed))).toEqual({ status: 'unavailable' });
    expect(await f.verifier.exchange(await f.presentation(f.request, signed))).toEqual({ status: 'rejected', reason: 'used' });
    expect(f.issue).toHaveBeenCalledTimes(1);
  });
});
