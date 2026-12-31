import { createHash } from 'node:crypto';
import { expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { canonicalJson } from '../src/domain/request-content.js';
import { hypervRequestTrial, verifyHypervRequest } from '../src/http/hyperv-request.js';
import { createSigner } from './support/signer.js';
import { readMigrations, splitSql } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

it('binds an actual guest-signed POST and current challenge to host evidence and existing DA issuance without CLI Sessions', async () => {
  const guest = await createSigner(), other = await createSigner();
  const host = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const challenge = 'current-verifier-challenge', url = 'https://broker.example' + hypervRequestTrial.path;
  const operation = { context: { request: 'request-1', delegator: { kind: 'human', id: 'owner' }, delegatee: 'workload',
    recipient: 'local', useMode: 'direct' }, permissions: [{ resource: 'repository:1', operation: 'write' }],
    ttl: 20, redelegates: false, parentId: null, approvalId: null };
  const document = { purpose: hypervRequestTrial.purpose, host: 'host', guest: 'guest-1', challenge, operation };
  const body = canonicalJson(document);
  const runtime = await startWorkerd(new URL('./hyperv-request-worker.ts', import.meta.url), { env: {
    DB: { type: 'd1', id: 'isolated-guest-proof' },
    CHALLENGE: { type: 'text', value: challenge },
  } });
  const sign = (text = body, target = url) => guest.sign(10, { method: 'POST', url: target, body: text, nonce: 'http-nonce-not-host-challenge' });
  const receipt = async (text = body, hostChallenge = challenge) => {
    const payload = new TextEncoder().encode(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'host',
      createHash('sha256').update(text).digest('base64url'), hostChallenge, 'vm-1', 'run-1', 'workload', guest.keyId, 10, 90]));
    return { payload, signature: new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, host.privateKey, payload)) };
  };
  const send = async (request: Request, observation?: ReturnType<typeof receipt>) => {
    const evidence = await (observation ?? receipt(await request.clone().text()));
    const headers = new Headers(request.headers);
    headers.set('x-trial-host-payload', base64urlEncode(evidence.payload));
    headers.set('x-trial-host-signature', base64urlEncode(evidence.signature));
    return (await runtime.dispatchFetch(request.url, { method: request.method, headers: Object.fromEntries(headers),
      ...(request.body !== null ? { body: await request.clone().arrayBuffer() } : {}) })).json();
  };
  try {
    const db = await runtime.getD1Database('DB');
    for (const migration of readMigrations()) await db.batch(splitSql(migration).map(sql => db.prepare(sql)));
    await db.batch([
      db.prepare("INSERT INTO humans VALUES ('owner', 'https://op.test', 'subject')"),
      db.prepare("INSERT INTO hyperv_hosts VALUES ('host', 'owner', ?, 1, NULL)")
        .bind(base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', host.publicKey)))),
      db.prepare("INSERT INTO hyperv_guests VALUES ('guest-1', 'host', 'vm-1', '1000', 'workload', ?, ?, 1, NULL)")
        .bind(JSON.stringify(guest.publicJwk), guest.keyId),
    ]);
    const mutableTrust = { humanId: 'owner', host: 'host', guest: 'guest-1', challenge };
    const mutableRequest = await sign(), mutableReceipt = await receipt();
    const pending = verifyHypervRequest(db as unknown as D1Database, mutableRequest, mutableReceipt, { status: 'verified', value: mutableTrust },
      { publicOrigin: 'https://broker.example', clockSkewSeconds: 0, maxValiditySeconds: 60 }, 10, hypervRequestTrial);
    mutableTrust.challenge = 'changed'; mutableTrust.guest = 'other'; mutableReceipt.signature.fill(0);
    mutableRequest.headers.set('signature', 'changed');
    expect(await pending).toMatchObject({ status: 'verified', value: { request: { challenge }, guest: { osUser: '1000' } } });
    const success = await send(await sign());
    expect(success).toMatchObject({ status: 'issued', delegations: 1,
      requestDigest: createHash('sha256').update(body).digest('base64url'),
      delegation: { context: operation.context, permissions: operation.permissions, presenterKeyRef: guest.keyId } });

    const changedBody = canonicalJson({ ...document, operation: { ...operation, ttl: 19 } });
    const valid = await sign();
    const cli = await sign(body, 'https://broker.example/v1/requests');
    const malformed = [
      canonicalJson({ ...document, purpose: 'cli-request' }),
      canonicalJson({ ...document, guest: 'old-registration' }),
      canonicalJson({ ...document, extra: true }),
      canonicalJson({ ...document, operation: { ...operation, extra: true } }),
      canonicalJson({ ...document, operation: { ...operation, context: { ...operation.context, delegatee: 'other' } } }),
      canonicalJson({ ...document, operation: { ...operation, permissions: [{ resource: 'repository:1', operation: 1 }] } }),
      body.replace('"challenge":', '"challenge":"duplicate", "challenge":'),
      body + ' ',
      body + ' '.repeat(16384),
    ];
    for (const request of [
      cli,
      await sign(body, url + '?other=1'),
      new Request(url, { method: 'POST', headers: cli.headers, body }),
      new Request(url, { method: 'POST', headers: valid.headers, body: changedBody }),
      await other.sign(10, { method: 'POST', url, body }),
      await guest.sign(10, { method: 'GET', url }),
      await guest.sign(10, { method: 'POST', url, body, created: 0, expires: 10 }),
      ...await Promise.all(malformed.map(text => sign(text))),
    ]) expect(await send(request), request.url).toMatchObject({ status: 'rejected', delegations: 0 });

    // This is a genuine, newly signed host receipt for the OLD guest signature's
    // body digest and the CURRENT challenge. Only the signed-body challenge check
    // prevents splicing these otherwise valid proofs together.
    const oldBody = canonicalJson({ ...document, challenge: 'old-verifier-challenge' });
    expect(await send(await sign(oldBody), receipt(oldBody, challenge)))
      .toMatchObject({ status: 'rejected', delegations: 0 });
    expect(await send(await sign(), receipt(oldBody, challenge))).toMatchObject({ status: 'rejected', delegations: 0 });
    const badReceipt = await receipt(); badReceipt.signature[0] = badReceipt.signature[0]! ^ 1;
    expect(await send(await sign(), Promise.resolve(badReceipt))).toMatchObject({ status: 'rejected', delegations: 0 });

    // Authenticity is not authority: this is well-formed, genuinely signed and
    // attested, but exceeds the already confirmed Policy.
    const outsidePolicy = canonicalJson({ ...document, operation: { ...operation,
      context: { ...operation.context, recipient: 'other' } } });
    expect(await send(await sign(outsidePolicy), receipt(outsidePolicy))).toMatchObject({ status: 'rejected', delegations: 0 });
    await db.prepare("UPDATE hyperv_hosts SET revoked_at = 9 WHERE id = 'host'").run();
    expect(await send(await sign())).toMatchObject({ status: 'rejected', delegations: 0 });
  } finally { await runtime.dispose(); }
}, 30000);
