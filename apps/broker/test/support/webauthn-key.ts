import { createHash, createSign, generateKeyPairSync } from 'node:crypto';

export const UP_UV = 0x05, BE = 0x08;
const AT = 0x40;
const sha256 = (value: string | Buffer) => createHash('sha256').update(value).digest();

/** Answers WebAuthn requests of one RP in software. No browser and no Windows Hello. */
export function softwareKey(origin: string, credentialId = crypto.getRandomValues(Buffer.alloc(32)), pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })) {
  const jwk = pair.publicKey.export({ format: 'jwk' }), id = credentialId.toString('base64url');
  const x = Buffer.from(jwk.x!, 'base64url'), y = Buffer.from(jwk.y!, 'base64url');
  const authData = (flags: number, rest = Buffer.alloc(0)) =>
    Buffer.concat([sha256(new URL(origin).hostname), Buffer.of(flags, 0, 0, 0, 0), rest]);
  const client = (type: string, challenge: string) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  return {
    id, pair, publicKey: Buffer.concat([Buffer.of(4), x, y]),
    create(challenge: string, extra = 0) {
      const attested = Buffer.concat([Buffer.alloc(16), Buffer.of(0, credentialId.length), credentialId,
        Buffer.from('a5010203262001215820', 'hex'), x, Buffer.from('225820', 'hex'), y]);
      return { id, response: { clientDataJSON: client('webauthn.create', challenge).toString('base64url'),
        authenticatorData: authData(UP_UV | AT | extra, attested).toString('base64url') } };
    },
    get(challenge: string, flags = UP_UV) {
      const data = authData(flags), clientData = client('webauthn.get', challenge);
      const signature = createSign('sha256').update(Buffer.concat([data, sha256(clientData)])).sign(pair.privateKey);
      return { id, response: { clientDataJSON: clientData.toString('base64url'), authenticatorData: data.toString('base64url'),
        signature: signature.toString('base64url') } };
    },
  };
}
