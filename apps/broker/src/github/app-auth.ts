import { signJwt, type JwsSigningKey } from '@mitomein/jws';

/** Only operator-converted PKCS#8 is accepted; never include key material in errors. */
export async function importGithubAppKey(pem: string): Promise<JwsSigningKey> {
  try {
    const match = typeof pem === 'string' && /^\s*-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)\s+-----END PRIVATE KEY-----\s*$/.exec(pem);
    if (!match) throw new Error();
    const der = Uint8Array.from(atob(match[1]!.replace(/\s/g, '')), c => c.charCodeAt(0));
    const privateKey = await crypto.subtle.importKey('pkcs8', der,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    const algorithm = privateKey.algorithm;
    if (!('modulusLength' in algorithm) || typeof algorithm.modulusLength !== 'number' || algorithm.modulusLength < 2048) throw new Error();
    return { kid: 'github-app', alg: 'RS256', privateKey };
  } catch {
    throw new Error('Invalid GitHub App private key');
  }
}

export async function githubAppJwt(key: JwsSigningKey, clientId: string, now: number): Promise<string> {
  if (typeof clientId !== 'string' || !clientId.trim() || !Number.isSafeInteger(now) || !Number.isSafeInteger(now + 540) || now < 60 || key.alg !== 'RS256') {
    throw new Error('Invalid GitHub App authentication configuration');
  }
  try {
    return await signJwt(key, 'JWT', { iat: now - 60, exp: now + 540, iss: clientId });
  } catch {
    throw new Error('GitHub App signing failed');
  }
}
