import * as fc from 'fast-check';
import { beforeAll, expect, it } from 'vitest';
import { signPresentation, verifyPresentation, type PresentationMessage } from '../src/http/delegation-presentation.js';
import { createSigner, signRequest } from './support/signer.js';

const url = 'https://verifier.example/v1/credentials';
const times = { createdAt: 1_800_000_000, expiresAt: 1_800_000_060 };
const id = fc.string({ unit: 'binary', minLength: 1, maxLength: 20 });
const contents = fc.record({
  recipient: fc.record({ issuer: id, subject: id }, { noNullPrototype: true }),
  permissions: fc.uniqueArray(fc.record({ rprv: id, resource: id, operation: id }, { noNullPrototype: true }),
    { minLength: 1, maxLength: 3, selector: p => JSON.stringify([p.rprv, p.resource, p.operation]) }),
  assertions: fc.uniqueArray(id, { minLength: 1, maxLength: 3 }),
}, { noNullPrototype: true });
const content = {
  recipient: { issuer: 'urn:idp', subject: 'workload' },
  permissions: [{ rprv: 'urn:rprv', resource: 'r', operation: 'read' }, { rprv: 'urn:rprv', resource: 'r', operation: 'write' }],
  assertions: ['a.b.c', 'd.e.f'],
};

type Signer = Awaited<ReturnType<typeof createSigner>>;
let presenter: Signer;
let other: Signer;
beforeAll(async () => { [presenter, other] = await Promise.all([createSigner(), createSigner()]); });

async function received(request: Request): Promise<PresentationMessage> {
  return { method: request.method, url: request.url, headers: request.headers, body: new Uint8Array(await request.arrayBuffer()) };
}

const nonce = 'A'.repeat(22);
const input = (changes: Record<string, string> = {}) => Object.entries({ created: '1800000000', expires: '1800000060',
  nonce: `"${nonce}"`, keyid: `"${presenter.keyId}"`, alg: '"ml-dsa-65"', tag: '"mitomein-delegation-presentation-v1"', ...changes })
  .map(([name, value]) => `;${name}=${value}`).join('');
const body = () => JSON.stringify({ ...content, presenterKey: (presenter.publicJwk as { pub: string }).pub });
// Signs anything with the presenter's own key, so a rejection cannot come from the signature.
const signAnything = async (options: Parameters<typeof signRequest>[3] = {}) =>
  received(await signRequest(presenter.keys.privateKey, presenter.keyId, 0, { method: 'POST', url, body: body(), params: input(), ...options }));

it('returns exactly what was signed after an HTTP request carried it', async () => {
  const nonces = new Set<string>();
  await fc.assert(fc.asyncProperty(contents, fc.nat(), fc.nat(), async (signed, createdAt, expiresAt) => {
    const message = await signPresentation(url, signed, presenter.keys, { createdAt, expiresAt });
    const verified = await verifyPresentation(url, await received(new Request(message.url, message)));
    expect(verified).toEqual({ createdAt, expiresAt, nonce: expect.any(String), presenterKeyThumbprint: presenter.keyId,
      request: { ...signed, presenterKey: (presenter.publicJwk as { pub: string }).pub } });
    nonces.add(verified!.nonce);
  }), { numRuns: 50 });
  expect(nonces.size).toBe(50);
});

it('binds the whole request to one proof', async () => {
  // Every part comes from a valid message, so only the binding between the parts can fail.
  const change = fc.constantFrom('recipient', 'permissions', 'assertions', 'key', 'url', 'method', 'signature', 'signature-input');
  await fc.assert(fc.asyncProperty(contents, contents, change, fc.boolean(), async (a, b, part, keepDigest) => {
    fc.pre(part in a ? JSON.stringify(a[part as keyof typeof a]) !== JSON.stringify(b[part as keyof typeof b]) : true);
    const message = await signPresentation(url, a, presenter.keys, times);
    expect(await verifyPresentation(url, message)).not.toBeNull();
    const headers = new Headers(message.headers);
    if (part === 'url') {
      const elsewhere = `${url}/other`;
      expect(await verifyPresentation(elsewhere, message)).toBeNull();
      expect(await verifyPresentation(elsewhere, { ...message, url: elsewhere })).toBeNull();
    } else if (part === 'method') {
      expect(await verifyPresentation(url, { ...message, method: 'PUT' })).toBeNull();
    } else {
      const mixed = part in a ? { ...a, [part]: b[part as keyof typeof b] } : a;
      const swapped = await signPresentation(url, mixed, part === 'key' ? other.keys : presenter.keys, times);
      if (part.startsWith('signature')) headers.set(part, swapped.headers.get(part)!);
      else if (!keepDigest) headers.set('content-digest', swapped.headers.get('content-digest')!);
      expect(await verifyPresentation(url, { ...message, headers, body: swapped.body })).toBeNull();
    }
  }));
});

it('rejects other profiles and every second spelling even when the presenter signed them', async () => {
  const control = await verifyPresentation(url, await signAnything());
  expect(control).toMatchObject({ ...times, nonce, request: content });

  const text = body();
  const bodies = [` ${text}`, `\ufeff${text}`, text.replace('"r"', '"\\u0072"'), text.replace('{', '{"approval":"request",'),
    text.replace('{', '{"assertions":["x"],'), text.replace('"resource":"r"', '"resource":"x","resource":"r"'),
    text.replace('"resource":"r","operation":"read"', '"operation":"read","resource":"r"'),
    text.replace('"resource":"r"', '"resource":1'), text.replace('"resource":"r"', '"resource":"\\ud800"'), text.replace('"resource":"r"', '"resource":""'),
    JSON.stringify({ ...JSON.parse(text), assertions: [] }), JSON.stringify({ ...JSON.parse(text), permissions: [] }),
    JSON.stringify({ ...JSON.parse(text), assertions: ['a.b.c', 'a.b.c'] }),
    JSON.stringify({ ...JSON.parse(text), permissions: [content.permissions[0], content.permissions[0]] }), '[]', 'null', ''];
  const params = [input({ tag: '"da-trial-pop"' }), input({ tag: '"mitomein-v1"' }), input({ alg: '"ed25519"' }), input({ keyid: `"${other.keyId}"` }),
    input({ nonce: '"AAAA"' }), input({ nonce: `"${nonce.slice(1)}B"` }), input({ created: '1800000000.0' }), input({ created: '"1800000000"' }),
    `${input()};created=1`, `;nonce="x"${input()}`, `${input()};extra=1`, input().replace(/;expires=\d+/, ''), input().replace(';created=', '; created=')];
  const components = [['@method', '@target-uri'], ['@target-uri', '@method', 'content-digest'], ['@method', '@target-uri', 'content-digest', '@authority']];
  for (const changed of [{ method: 'PUT' }, ...bodies.map(body => ({ body })), ...params.map(params => ({ params })), ...components.map(components => ({ components }))]) {
    expect(await verifyPresentation(url, await signAnything(changed)), JSON.stringify(changed).slice(0, 200)).toBeNull();
  }

  const message = await signAnything();
  for (const name of ['content-digest', 'signature-input', 'signature']) {
    const value = message.headers.get(name)!;
    for (const spelling of [`${value}, ${value}`, `${value}, x=1`, `${value};x`, '']) {
      const headers = new Headers(message.headers);
      headers.set(name, spelling);
      expect(await verifyPresentation(url, { ...message, headers }), `${name}: ${spelling.slice(-20)}`).toBeNull();
    }
  }
});
