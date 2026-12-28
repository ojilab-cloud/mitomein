import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';
import { Miniflare } from 'miniflare';
import { describe, expect, it } from 'vitest';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { daExchangeProofBytes, type DaExchangeRequest } from '../src/domain/da-exchange.js';
import { inspectAssertion } from './support/da-wire.js';
import { base64urlEncode } from '@mitomein/base64url';
import type { DaDelegation, DaIssueRequest, DaIssuanceChecks } from '../src/domain/da-issuance.js';

const verified = <T>(value: T) => ({ status: 'verified' as const, value });
const permission = { resource: 'synthetic:1', operation: 'read' };
const context = { request: 'synthetic-request', delegator: { kind: 'human' as const, id: 'owner' }, delegatee: 'w1', recipient: 'w1', useMode: 'direct' as const };
const issueRequest: DaIssueRequest = { context, permissions: [permission], parentId: null, approvalId: 'approval', ttl: 10, redelegates: false };

type WireSigned = string;

async function bundle(name: string): Promise<string> {
  const result = await build({ configFile: false, logLevel: 'warn', build: { write: false, minify: false,
    lib: { entry: fileURLToPath(new URL(`./support/da-d1/${name}-worker.ts`, import.meta.url)), formats: ['es'], fileName: name } } });
  const outputs = (Array.isArray(result) ? result : [result]).flatMap(b => {
    if (!('output' in b)) throw new Error('Watch mode is forbidden');
    return b.output;
  }).filter(o => o.type === 'chunk');
  if (outputs.length !== 1) throw new Error('Expected a self-contained test worker');
  return outputs[0]!.code;
}
async function setup() {
  const workers = await Promise.all(['authority', 'verifier'].map(async name => ({ config: {
    name, compatibilityDate: '2026-10-01', compatibilityFlags: ['webcrypto_modern_algorithms'],
    manifest: { mainModule: `${name}.js`, modules: { [`${name}.js`]: { type: 'esm' as const, contents: await bundle(name) } } },
    env: { DB: { type: 'd1' as const, id: `isolated-${name}` } },
  }, dev: { outboundService: { type: 'fetcher' as const, handler() { throw new Error('Outbound access forbidden'); } } } })));
  const mf = new Miniflare({ workers, host: '127.0.0.1', port: 0 });
  try {
    const daDb = await mf.getD1Database('DB', 'authority');
    const verifierDb = await mf.getD1Database('DB', 'verifier');
    await daDb.exec(await readFile(new URL('./support/da-d1/schema.sql', import.meta.url), 'utf8'));
    await verifierDb.exec(await readFile(new URL('./support/da-d1/exchange-schema.sql', import.meta.url), 'utf8'));
    await verifierDb.exec('CREATE TABLE synthetic_issues (id INTEGER PRIMARY KEY, expires_at INTEGER NOT NULL)');
    await verifierDb.exec('CREATE TABLE synthetic_revocations (id INTEGER PRIMARY KEY, result TEXT NOT NULL)');
    const authority = await mf.getWorker('authority');
    const verifier = await mf.getWorker('verifier');
    const post = async (worker: typeof authority, path: string, input: unknown): Promise<unknown> => {
      const r = await worker.fetch(`https://synthetic.invalid${path}`, { method: 'POST', body: JSON.stringify(input), redirect: 'manual' });
      expect(r.status).toBe(200);
      return r.json();
    };
    const da = (path: string, input: unknown) => post(authority, path, input);
    const verify = (path: string, input: unknown) => post(verifier, path, input);
    const presenter = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
    const presenterJwk = await crypto.subtle.exportKey('jwk', presenter.publicKey);
    const keyRef = await jwkThumbprint(presenterJwk as Record<string, unknown>);
    const checks: DaIssuanceChecks = { authentication: verified({ context, actor: 'w1', sessionId: 'synthetic-session', sessionUntil: 90 }),
      verifier: verified({ context, permissions: [permission], audience: 'synthetic-verifier' }),
      presenter: verified({ context, presenterKeyRef: keyRef, sessionUntil: 90 }), authority: verified([permission]), mandatoryApproval: verified([]) };
    const publicKey = await da('/initialize', { kid: 'old-da-key', config: { human: 'owner', now: 1, maxTtl: 10 }, confirmed: verified({ human: 'owner',
      policies: [{ binding: context, allowsRedelegation: false, policy: { id: 'policy', delegator: 'owner', permissionSetId: 'set',
        condition: { kind: 'cli' }, rule: 'ApprovalRequest', permissions: [permission], validFrom: 0, validUntil: 100, maxGrantDuration: 10 } }],
      approvals: [{ id: 'approval', context, permissions: [permission], validFrom: 0, validUntil: 30, allowsRedelegation: false }],
    }) }) as { kid: string; jwk: JsonWebKey };
    const trust = (keys: readonly { kid: string; jwk: JsonWebKey }[], issuer = 'synthetic-da') => verify('/trust', { issuer, keys });
    await trust([publicKey]);
    const issue = (now = 1) => da('/issue', { request: issueRequest, checks, now });
    const issued = async (now = 1) => {
      const result = await issue(now) as { status: string; delegation: DaDelegation };
      expect(result.status).toBe('issued');
      return result.delegation;
    };
    const sign = (id: string) => da('/sign', { id }) as Promise<WireSigned>;
    const present = async (signed: WireSigned, now: number, suppliedNonce?: string) => {
      const { nonce } = suppliedNonce ? { nonce: suppliedNonce } : await verify('/challenge', { now }) as { nonce: string };
      const d = inspectAssertion(signed).delegation;
      const request: DaExchangeRequest = { audience: d.audience, delegatee: d.context.delegatee, recipient: d.context.recipient,
        useMode: d.context.useMode, permissions: d.permissions, expiresAt: d.expiresAt };
      const proof = await crypto.subtle.sign('ML-DSA-65', presenter.privateKey, daExchangeProofBytes(signed, nonce, request));
      return { signed, nonce, request, presenterJwk, proof: [...new Uint8Array(proof)] };
    };
    return { mf, da, verify, daDb, verifierDb, issue, issued, sign, present, trust, publicKey };
  } catch (error) { await mf.dispose(); throw error; }
}

describe('DA vertical path inside real workerd with independent local D1 databases', () => {
  it('checks actual synthetic Provider responses, withholds unsafe results, and never reissues a burned D1 claim', async () => {
    const s = await setup();
    try {
      const cases = [
        { providerCase: 'normal', status: 'issued' },
        { providerCase: 'wrong-target', status: 'withheld', reason: 'provider-result', revocation: 'confirmed' },
        { providerCase: 'extra-rights', status: 'withheld', reason: 'provider-result', revocation: 'confirmed' },
        { providerCase: 'missing-scope', status: 'withheld', reason: 'provider-result', revocation: 'confirmed' },
        { providerCase: 'extended-deadline', status: 'withheld', reason: 'provider-result', revocation: 'confirmed' },
        { providerCase: 'missing-deadline', status: 'withheld', reason: 'provider-result', revocation: 'confirmed' },
        { providerCase: 'normal', afterIssueNow: 11, status: 'withheld', reason: 'expiry', revocation: 'confirmed' },
        { providerCase: 'normal', afterIssueNow: 1, status: 'withheld', reason: 'expiry', revocation: 'confirmed' },
        { providerCase: 'normal', afterClaimNow: 5, afterIssueNow: 3, status: 'withheld', reason: 'expiry', revocation: 'confirmed' },
        { providerCase: 'revocation-throws', afterIssueNow: 11, status: 'withheld', reason: 'expiry', revocation: 'unknown' },
        { providerCase: 'no-revocation', afterIssueNow: 11, status: 'withheld', reason: 'expiry', revocation: 'not-attempted' },
        { providerCase: 'lost-response', status: 'outcome-unknown', revocation: 'not-attempted' },
      ];
      for (const { providerCase, afterClaimNow, afterIssueNow, ...expected } of cases) {
        const signed = await s.sign((await s.issued()).id);
        const presentation = await s.present(signed, 2);
        const result = await s.verify('/exchange', { presentation, now: 2, providerCase, afterClaimNow, afterIssueNow });
        if (expected.status === 'issued') expect(result).toEqual({ status: 'issued', value: 'synthetic-private-value' });
        else {
          expect(result).toEqual(expected);
          expect(JSON.stringify(result)).not.toContain('synthetic-private-value');
        }
        expect(await s.verify('/exchange', { presentation, now: 2 })).toEqual({ status: 'rejected', reason: 'used' });
        expect(await s.verify('/exchange', { presentation: await s.present(signed, 2), now: 2 }))
          .toEqual({ status: 'rejected', reason: 'used' });
      }
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toHaveLength(cases.length);
      expect((await s.verifierDb.prepare('SELECT result FROM synthetic_revocations').all()).results)
        .toEqual([...Array.from({ length: 8 }, () => ({ result: 'confirmed' })), { result: 'unknown' }]);
      const claims = (await s.verifierDb.prepare('SELECT * FROM da_exchange_claims').all()).results;
      expect(claims).toHaveLength(cases.length);
      expect(JSON.stringify(claims)).not.toContain('synthetic-private-value');
    } finally { await s.mf.dispose(); }
  });

  it('refuses an unshortenable GitHub-like one-hour deadline before issuing or claiming', async () => {
    const s = await setup();
    try {
      const signed = await s.sign((await s.issued()).id);
      const presentation = await s.present(signed, 2);
      for (const p of [presentation, presentation, await s.present(signed, 2)]) {
        expect(await s.verify('/exchange', { presentation: p, now: 2, providerCase: 'github-fixed-hour' }))
          .toEqual({ status: 'rejected', reason: 'unenforceable' });
      }
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toEqual([]);
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_revocations').all()).results).toEqual([]);
      expect((await s.verifierDb.prepare('SELECT * FROM da_exchange_claims').all()).results).toEqual([]);
      // A rejected preparation did not consume the nonce or delegation.
      expect(await s.verify('/exchange', { presentation, now: 2 })).toMatchObject({ status: 'issued' });
    } finally { await s.mf.dispose(); }
  });

  it('verifies received compact bytes, enforces bindings, and binds possession to the complete compact value', async () => {
    const s = await setup();
    try {
      const d = await s.issued();
      const signed = await s.sign(d.id);
      const a = inspectAssertion(signed);
      const text = JSON.stringify({ delegation: a.delegation, issuer: a.issuer, version: a.version, format: a.format }, null, 2)
        .replace('"version": 1', '"version": 1e0');
      const alternate = await s.da('/synthetic-sign-text', { text }) as string;
      const p = await s.present(alternate, 2);
      const pieces = alternate.split('.');
      const substituted = `${pieces[0]}.${base64urlEncode(new TextEncoder().encode(JSON.stringify(inspectAssertion(alternate))))}.${pieces[2]}`;
      const badPresentations = [
        await s.present(substituted, 2, p.nonce),
        { ...p, signed }, // Same claims, different signed compact bytes; old proof cannot be reused.
        { ...p, request: { ...p.request, audience: 'other-verifier' } },
        { ...p, request: { ...p.request, recipient: 'other-workload' } },
        { ...p, request: { ...p.request, useMode: 'proxy' } },
      ];
      for (const presentation of badPresentations) {
        expect(await s.verify('/exchange', { presentation, now: 2 })).toMatchObject({ status: 'rejected' });
      }
      for (const payload of [
        { ...a, issuer: 'other-da' }, { ...a, version: 2 }, { ...a, format: 'JWT' },
        { ...a, delegation: { ...a.delegation, presenterKeyRef: 'other-key' } },
        { ...a, delegation: { ...a.delegation, audience: 'other-verifier' } },
      ]) {
        const invalid = await s.da('/synthetic-sign-text', { text: JSON.stringify(payload) }) as string;
        expect(await s.verify('/exchange', { presentation: await s.present(invalid, 2, p.nonce), now: 2 })).toMatchObject({ status: 'rejected' });
      }
      for (const text of [JSON.stringify(a).replace('"version":1', '"version":2,"version":1'), '{}']) {
        const invalid = await s.da('/synthetic-sign-text', { text }) as string;
        expect(await s.verify('/exchange', { presentation: { ...p, signed: invalid }, now: 2 })).toMatchObject({ status: 'rejected' });
      }
      expect((await s.verifierDb.prepare('SELECT * FROM da_exchange_claims').all()).results).toEqual([]);
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toEqual([]);
      expect(await s.verify('/exchange', { presentation: p, now: 2 })).toMatchObject({ status: 'issued' });
      expect(await s.verify('/exchange', { presentation: await s.present(signed, 2), now: 2 })).toEqual({ status: 'rejected', reason: 'used' });
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toHaveLength(1);
    } finally { await s.mf.dispose(); }
  }, 30000);

  it('commits concurrent unique immutable records, signs only IDs, and exchanges each at most once', async () => {
    const s = await setup();
    try {
      const delegations = await Promise.all(Array.from({ length: 8 }, () => s.issued()));
      expect(new Set(delegations.map(d => d.id)).size).toBe(8);
      expect(await s.sign('not-committed')).toBeNull();
      const first = delegations[0]!;
      const signed = await s.sign(first.id);
      expect(inspectAssertion(signed).delegation).toEqual(first);
      await expect(s.daDb.prepare('UPDATE da_delegations SET body = ? WHERE id = ?').bind('{}', first.id).run()).rejects.toThrow();
      const p = await s.present(signed, 2);
      const results = await Promise.all(Array.from({ length: 8 }, () => s.verify('/exchange', { presentation: p, now: 2 })));
      expect(results.filter(r => (r as { status: string }).status === 'issued')).toEqual([
        { status: 'issued', value: 'synthetic-private-value' },
      ]);
      expect(results.filter(r => (r as { status: string }).status === 'rejected')).toHaveLength(7);
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toHaveLength(1);
      const fresh = await s.present(signed, 2);
      expect(await s.verify('/exchange', { presentation: fresh, now: 2 })).toEqual({ status: 'rejected', reason: 'used' });
      // A failed delegation claim must NOT consume its fresh nonce.
      const second = await s.present(await s.sign(delegations[1]!.id), 2, fresh.nonce);
      expect(await s.verify('/exchange', { presentation: second, now: 2 })).toMatchObject({ status: 'issued' });
      // A consumed nonce must NOT claim a different delegation.
      const thirdSigned = await s.sign(delegations[2]!.id);
      expect(await s.verify('/exchange', { presentation: await s.present(thirdSigned, 2, p.nonce), now: 2 }))
        .toEqual({ status: 'rejected', reason: 'used' });
      expect(await s.verify('/exchange', { presentation: await s.present(thirdSigned, 2), now: 2 })).toMatchObject({ status: 'issued' });
      const fourthSigned = await s.sign(delegations[3]!.id);
      const differentNonces = await Promise.all(Array.from({ length: 8 }, () => s.present(fourthSigned, 2)));
      expect(new Set(differentNonces.map(p => p.nonce)).size).toBe(8);
      const competing = await Promise.all(differentNonces.map(presentation => s.verify('/exchange', { presentation, now: 2 })));
      expect(competing.filter(r => (r as { status: string }).status === 'issued')).toHaveLength(1);
      expect(competing.filter(r => (r as { status: string }).status === 'rejected')).toHaveLength(7);
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toHaveLength(4);
      expect((await s.verifierDb.prepare('SELECT * FROM da_exchange_claims').all()).results).toHaveLength(4);
      // Database isolation is real: neither side has the other's tables.
      await expect(s.verifierDb.prepare('SELECT * FROM da_delegations').all()).rejects.toThrow();
      await expect(s.daDb.prepare('SELECT * FROM da_exchange_claims').all()).rejects.toThrow();
    } finally { await s.mf.dispose(); }
  }, 30000);

  it('rejects new issuance after withdrawal while old unused assertions exchange only before expiry', async () => {
    const s = await setup();
    try {
      const before = await s.issued();
      const atBoundary = await s.issued();
      const signed = await s.sign(before.id);
      await s.da('/withdraw', { confirmation: verified({ human: 'owner', reference: { kind: 'approval', id: 'approval' } }) });
      const rejected = await Promise.all(Array.from({ length: 8 }, () => s.issue(2)));
      for (const result of rejected) expect(result).toMatchObject({ status: 'rejected' });
      // Signing after withdrawal still derives only the unchanged pre-withdrawal record.
      expect(inspectAssertion(await s.sign(before.id))).toEqual(inspectAssertion(signed));
      expect(await s.verify('/exchange', { presentation: await s.present(signed, 10), now: 10 }))
        .toEqual({ status: 'issued', value: 'synthetic-private-value' });
      const p = await s.present(await s.sign(atBoundary.id), 10);
      expect(await s.verify('/exchange', { presentation: p, now: 11 })).toEqual({ status: 'rejected', reason: 'expiry' });
      expect(await s.verify('/exchange', { presentation: p, now: 12 })).toEqual({ status: 'rejected', reason: 'expiry' });
      expect((await s.daDb.prepare('SELECT body FROM da_delegations').all()).results).toHaveLength(2);
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toEqual([{ id: 1, expires_at: 11 }]);
    } finally { await s.mf.dispose(); }
  }, 30000);

  it('applies supplied key sets for rollover and stops without resetting issuer/delegation claims', async () => {
    const s = await setup();
    try {
      const records = await Promise.all(Array.from({ length: 4 }, () => s.issued()));
      const oldSigned = await Promise.all(records.map(d => s.sign(d.id)));
      const nextKey = await s.da('/rotate-key', { kid: 'new-da-key' }) as { kid: string; jwk: JsonWebKey };
      const newSigned = await Promise.all(records.map(d => s.sign(d.id)));
      for (const [i, signed] of newSigned.entries()) {
        expect(inspectAssertion(signed)).toEqual(inspectAssertion(oldSigned[i]!));
      }
      const exchange = async (signed: string) => s.verify('/exchange', { presentation: await s.present(signed, 2), now: 2 });
      const claims = async () => (await s.verifierDb.prepare('SELECT issuer, delegation_id FROM da_exchange_claims').all()).results;
      // Changing the DA signing key does not update a disconnected verifier.
      expect(await exchange(newSigned[0]!)).toEqual({ status: 'rejected', reason: 'binding' });
      expect(await exchange(oldSigned[0]!)).toMatchObject({ status: 'issued' });
      await s.trust([s.publicKey, nextKey]);
      expect(await exchange(newSigned[0]!)).toEqual({ status: 'rejected', reason: 'used' });
      expect(await exchange(newSigned[1]!)).toMatchObject({ status: 'issued' });
      expect(await exchange(oldSigned[1]!)).toEqual({ status: 'rejected', reason: 'used' });
      expect(await claims()).toHaveLength(2);

      // Ambiguous kid configuration rejects even an otherwise matching key.
      await s.trust([s.publicKey, { ...nextKey, kid: s.publicKey.kid }]);
      expect(await exchange(oldSigned[2]!)).toEqual({ status: 'rejected', reason: 'binding' });
      expect(await exchange(newSigned[2]!)).toEqual({ status: 'rejected', reason: 'binding' });
      await s.trust([nextKey], 'another-instance');
      expect(await exchange(newSigned[2]!)).toEqual({ status: 'rejected', reason: 'binding' });
      await s.trust([nextKey]);
      const oldPresentation = await s.present(oldSigned[2]!, 2);
      expect(await s.verify('/exchange', { presentation: oldPresentation, now: 2 })).toEqual({ status: 'rejected', reason: 'binding' });
      expect(await claims()).toHaveLength(2);
      // Rejected stopped-key input burns neither delegation nor its unused nonce.
      expect(await s.verify('/exchange', { presentation: await s.present(newSigned[2]!, 2, oldPresentation.nonce), now: 2 }))
        .toMatchObject({ status: 'issued' });
      await s.trust([]);
      const stopped = await s.present(newSigned[3]!, 2);
      expect(await exchange(oldSigned[3]!)).toEqual({ status: 'rejected', reason: 'binding' });
      expect(await s.verify('/exchange', { presentation: stopped, now: 2 })).toEqual({ status: 'rejected', reason: 'binding' });
      expect(await claims()).toHaveLength(3);
      await s.trust([nextKey]);
      expect(await s.verify('/exchange', { presentation: stopped, now: 2 })).toMatchObject({ status: 'issued' });
      expect(await exchange(newSigned[0]!)).toEqual({ status: 'rejected', reason: 'used' });
      expect(await claims()).toHaveLength(4);
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toHaveLength(4);
      expect((await s.daDb.prepare('SELECT body FROM da_delegations').all()).results).toHaveLength(4);
    } finally { await s.mf.dispose(); }
  }, 30000);

  it('verifies nonce possession before claiming and rejects issuance at the approval deadline', async () => {
    const s = await setup();
    try {
      const d = await s.issued(29);
      expect(d.expiresAt).toBe(30);
      expect(await s.issue(30)).toMatchObject({ status: 'rejected' });
      const p = await s.present(await s.sign(d.id), 29);
      const damaged = { ...p, proof: p.proof.map((byte, i) => i === 0 ? byte ^ 1 : byte) };
      expect(await s.verify('/exchange', { presentation: damaged, now: 29 })).toEqual({ status: 'rejected', reason: 'proof' });
      expect((await s.verifierDb.prepare('SELECT * FROM da_exchange_claims').all()).results).toEqual([]);
      expect(await s.verify('/exchange', { presentation: p, now: 29 })).toMatchObject({ status: 'issued' });
      expect((await s.verifierDb.prepare('SELECT * FROM synthetic_issues').all()).results).toEqual([{ id: 1, expires_at: 30 }]);
    } finally { await s.mf.dispose(); }
  }, 30000);
});
