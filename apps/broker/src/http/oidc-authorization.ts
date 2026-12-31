import { s256CodeChallenge } from '@mitomein/pkce';
import type { ConsoleLoginConfig } from '../config/oidc.js';
import type { OidcClient } from '../oidc/client.js';
import { verifyIdToken, type HumanIdentity } from './oidc-rp.js';

/** The only callback registered at the OP. The state decides which purpose it serves. */
const redirectUri = (config: ConsoleLoginConfig): string => `${config.consoleOrigin}/v1/console/callback`;

export async function authorizationUrl(config: ConsoleLoginConfig, client: OidcClient,
  request: { readonly state: string; readonly nonce: string; readonly codeVerifier: string }): Promise<string> {
  const location = new URL((await client.discover()).authorization_endpoint);
  const google = config.issuer === 'https://accounts.google.com';
  for (const [name, value] of Object.entries({
    response_type: 'code', client_id: config.clientId, scope: google ? 'openid email' : 'openid',
    redirect_uri: redirectUri(config), state: request.state, nonce: request.nonce,
    code_challenge: await s256CodeChallenge(request.codeVerifier), code_challenge_method: 'S256', hd: config.hostedDomain,
  })) location.searchParams.set(name, value);
  return location.href;
}

/** The code of a successful authorization response, before any OP I/O. */
export function authorizationCode(params: URLSearchParams, issuer: string): string | undefined {
  const code = params.get('code');
  return params.has('error') || !code || code.length > 8192 || params.getAll('code').length !== 1 ||
    (params.has('iss') && (params.getAll('iss').length !== 1 || params.get('iss') !== issuer)) ? undefined : code;
}

/** Call only after spending the state. Throws unless the OP vouches for an identity under this nonce. */
export async function exchangeIdentity(config: ConsoleLoginConfig, client: OidcClient, params: URLSearchParams, code: string,
  pending: { readonly nonce: string; readonly codeVerifier: string }, now: () => number): Promise<HumanIdentity> {
  const metadata = await client.discover();
  if (metadata.authorization_response_iss_parameter_supported && params.get('iss') !== config.issuer) {
    throw new Error('Authorization response issuer missing');
  }
  const token = await client.exchange(metadata, code, pending.codeVerifier, redirectUri(config));
  const keys = await client.keys(metadata);
  return verifyIdToken(token, { ...config, keys }, pending.nonce, now());
}
