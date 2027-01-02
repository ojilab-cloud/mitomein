import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { createAssertionSigner, type DelegationAssertion } from '../src/domain/delegation-assertion.js';
import { signPresentation, type PresentationMessage } from '../src/http/delegation-presentation.js';
import { createDelegationVerifier, type ExerciseEvidence } from '../src/http/delegation-verifier.js';
import { applyMigrationsInWorkerd, migrationWorker } from './support/migrations.js';
import { createSigner } from './support/signer.js';

const url = 'https://verifier.example/v1/credentials';
const start = 1_800_000_000;
const delegator = { issuer: 'urn:idp', subject: 'human' };
const delegatee = { issuer: 'urn:idp', subject: 'workload' };

type Signer = Awaited<ReturnType<typeof createSigner>>;
let mf: Miniflare;
let database: D1Database;
let da: Signer;
let presenter: Signer;
let other: Signer;
let clock = start;
const verifiers: Awaited<ReturnType<typeof createDelegationVerifier>>[] = [];

beforeAll(async () => {
  mf = new Miniflare({
    workers: [{ config: { name: 'delegation-verifier', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'migrations.js', modules: { 'migrations.js': { type: 'esm', contents: migrationWorker() } } },
      env: { DB: { type: 'd1', id: 'isolated-delegation-verifier' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  await applyMigrationsInWorkerd(mf);
  database = await mf.getD1Database('DB') as unknown as D1Database;
  [da, presenter, other] = await Promise.all([createSigner(), createSigner(), createSigner()]);
  const trusted = [{ issuer: 'urn:da', publicKey: (da.publicJwk as { pub: string }).pub }];
  for (let i = 0; i < 2; i++) verifiers.push(await createDelegationVerifier({ url, audience: 'urn:verifier', trusted, database, now: () => clock,
    holds: ({ type, value }) => type === 'known' ? value === 'yes' : undefined }));
}, 30_000);
afterAll(() => mf?.dispose());

const permission = (i: number) => ({ rprv: 'urn:rprv', resource: `r${i}`, operation: 'read' });
/** Evidence values for a request in which the delegator holds everything. Permission i needs approval if flags[i]. */
const evidence = (flags: readonly boolean[], requested: number): ExerciseEvidence => ({
  authority: { status: 'verified', value: { delegator, requested: flags.slice(0, requested).map((_, i) => permission(i)),
    permissions: flags.map((approvalRequired, i) => ({ permission: permission(i), held: true, approvalRequired })) } },
  approvals: flags.flatMap((required, i) => required ? [{ issuer: 'urn:da', delegationId: `d${i}`, delegator, delegatee, permission: permission(i) }] : []),
});

interface Changes { assertion?: Partial<DelegationAssertion>; condition?: string; signer?: Signer; recipient?: typeof delegatee; expiresAt?: number }
async function present(count: number, requested: number, { assertion, condition = 'yes', signer = da, recipient = delegatee, expiresAt = start + 60 }: Changes = {}) {
  const sign = await createAssertionSigner('urn:da', signer.keys);
  const assertions = await Promise.all(Array.from({ length: count }, (_, i) => sign({ issuer: 'urn:da', audience: 'urn:verifier',
    presenterKey: presenter.keyId, issuedAt: start, expiresAt: start + 300,
    delegation: { id: `d${i}`, delegator, delegatee, permission: permission(i), conditions: [{ type: 'known', value: condition }] }, ...assertion })));
  return signPresentation(url, { recipient, permissions: Array.from({ length: requested }, (_, i) => permission(i)), assertions },
    presenter.keys, { createdAt: start, expiresAt });
}

const refusalOf = async (message: PresentationMessage) => (await database.prepare('SELECT reason, refused_at FROM presentation_refusals WHERE nonce = ?')
  .bind(/nonce="([^"]+)"/.exec(new Headers(message.headers).get('Signature-Input')!)![1]!).all()).results;

/** Sends one message and reports which steps ran. */
async function send(message: PresentationMessage, gathered: () => ExerciseEvidence, payOut: () => string = () => 'paid', verifier = verifiers[0]!) {
  const steps: string[] = [];
  const outcome = await verifier(message, async () => { steps.push('gather'); return gathered(); },
    async () => { steps.push('pay'); return payOut(); }).then(result => result.ok ? result.value : result.status, (error: Error) => error.message);
  return { outcome, steps };
}
const cases = fc.tuple(fc.array(fc.boolean(), { minLength: 1, maxLength: 3 }), fc.nat()).map(([flags, n]) => ({ flags, requested: 1 + n % flags.length }));

it('pays out once for what was signed, however many copies reach the verifiers together', async () => {
  clock = start;
  await fc.assert(fc.asyncProperty(cases, fc.integer({ min: 1, max: 5 }), async ({ flags, requested }, copies) => {
    const message = await present(flags.length, requested);
    const paid: unknown[] = [];
    const results = await Promise.all(Array.from({ length: copies }, (_, i) => verifiers[i % 2]!(message,
      async (presented, asked) => {
        expect(presented).toMatchObject({ delegator, delegatee });
        expect(asked).toEqual(flags.slice(0, requested).map((_, i) => permission(i)));
        return evidence(flags, requested);
      },
      async (exercise, presentation) => { paid.push({ exercise, permissions: presentation.request.permissions }); return 'paid'; })));
    expect(results.filter(r => r.ok)).toEqual([{ ok: true, value: 'paid' }]);
    expect(results.filter(r => !r.ok)).toEqual(Array(copies - 1).fill({ ok: false, status: 409 }));
    expect(paid).toEqual([{ permissions: flags.slice(0, requested).map((_, i) => permission(i)),
      exercise: { delegator, delegatee, grounds: flags.map((approvalRequired, i) => ({ permission: permission(i), issuer: 'urn:da', delegationId: `d${i}`, approvalRequired })) } }]);
  }), { numRuns: 30 });
}, 30_000);

it('stops before the replay record and the Provider when the presentation itself fails', async () => {
  const good = () => evidence([false, true], 1);
  const records = async () => (await database.prepare('SELECT (SELECT count(*) FROM presentation_replays) + (SELECT count(*) FROM presentation_refusals) AS n').all<{ n: number }>()).results[0]!.n;
  const before = await records();
  clock = start;
  const signed = await present(2, 1);
  const swapped = await present(2, 2);
  const failures: [number, PresentationMessage][] = [
    [401, { ...signed, body: swapped.body }],
    [401, { ...signed, url: `${url}/other` }],
    [401, await present(2, 1, { signer: other })],
    [401, await present(2, 1, { assertion: { audience: 'urn:other' } })],
    [403, await present(2, 1, { assertion: { presenterKey: other.keyId } })],
    [403, await present(2, 1, { assertion: { issuedAt: start + 1 } })],
    [403, await present(2, 1, { recipient: delegator })],
    [403, await present(2, 1, { condition: 'no' })],
    [403, await present(1, 2)],
  ];
  for (const [status, message] of failures) expect(await send(message, good)).toEqual({ outcome: status, steps: [] });
  expect(await records()).toBe(before);
  // The same request is still unused, so what stopped the others was their defect.
  expect(await send(signed, good)).toEqual({ outcome: 'paid', steps: ['gather', 'pay'] });
});

it('limits a signed ten-minute assertion by its age even with a fresh proof of possession', async () => {
  const sign = await createAssertionSigner('urn:da', da.keys);
  const token = await sign({ issuer: 'urn:da', audience: 'urn:verifier', presenterKey: presenter.keyId,
    issuedAt: start, expiresAt: start + 600, delegation: { id: 'd0', delegator, delegatee, permission: permission(0), conditions: [] } });
  const request = { recipient: delegatee, permissions: [permission(0)], assertions: [token] };
  for (const [age, lifetime, accepted] of [[0, 60, true], [299, 60, true], [300, 60, false], [0, 61, false]] as const) {
    clock = start + age;
    const message = await signPresentation(url, request, presenter.keys, { createdAt: clock, expiresAt: clock + lifetime });
    expect(await send(message, () => evidence([false], 1))).toEqual(accepted
      ? { outcome: 'paid', steps: ['gather', 'pay'] } : { outcome: 403, steps: [] });
  }
});

it('decides again after the evidence arrives, and never frees a used presentation', async () => {
  const fail = (): never => { throw new Error('lost'); };
  const good = evidence([true], 1);
  const late = (seconds: number) => () => { clock = start + seconds; return good; };
  // After the steps, the recorded reason and the seconds until it was decided.
  const outcomes: [string | number, string[], [string, number] | null, () => ExerciseEvidence, { payOut?: () => string; changes?: Changes }?][] = [
    ['paid', ['gather', 'pay'], null, late(59)],
    [403, ['gather'], ['not-authorized', 60], late(60)],
    // The assertion can expire while the proof of possession is still valid.
    [403, ['gather'], ['not-authorized', 30], late(30), { changes: { assertion: { expiresAt: start + 30 } } }],
    [403, ['gather'], ['not-authorized', 0], () => ({ ...good, approvals: [] })],
    [503, ['gather'], ['rules-unavailable', 0], () => ({ ...good, authority: { status: 'unavailable', reason: 'timeout' } })],
    ['lost', ['gather'], ['evaluation-failed', 0], fail],
    ['lost', ['gather', 'pay'], null, () => good, { payOut: fail }],
  ];
  for (const [outcome, steps, refusal, gathered, { payOut, changes } = {}] of outcomes) {
    clock = start;
    const message = await present(1, 1, changes);
    expect(await send(message, gathered, payOut)).toEqual({ outcome, steps });
    clock = start;
    expect(await send(message, () => good)).toEqual({ outcome: 409, steps: [] });
    expect(await refusalOf(message)).toEqual(refusal ? [{ reason: refusal[0], refused_at: start + refusal[1] }] : []);
  }
});
