import { verifyJws, type JwsAlgorithm, type JwsVerificationKey } from "@mitomein/jws";

/** A trust configuration supplied by the operator, never by an ID token or login request. */
export type OidcRpTrust = {
  readonly issuer: string;
  readonly clientId: string;
  readonly hostedDomain: string;
  readonly algorithms: readonly JwsAlgorithm[];
  /** Keys already obtained from this issuer's trusted JWKS, not a token header URL. */
  readonly keys: readonly JwsVerificationKey[];
};

export type HumanIdentity = {
  readonly issuer: string;
  readonly subject: string;
};

export type HumanPrincipal = {
  readonly id: string;
  readonly identity: HumanIdentity;
};

export type IdTokenFailureStage = 'verification-context' | 'verification-signature' |
  'verification-iss' | 'verification-iss-google-bare' | 'verification-iss-google-https' |
  'verification-sub' | 'verification-aud' | 'verification-azp' |
  'verification-hd-missing' | 'verification-hd-mismatch' | 'verification-nonce' | 'verification-time';

export class InvalidIdTokenError extends Error {
  override readonly name = "InvalidIdTokenError";
  constructor(message: string, readonly stage: IdTokenFailureStage = 'verification-context') {
    super(message);
  }
}

/**
 * Verifies the strict authlib JWS profile and the RP claims. This creates neither a
 * session nor authority. The caller owns the pending login's nonce and its one-time
 * consumption. No network access or email-based account linking occurs here.
 *
 * This profile accepts exactly one audience, including a singleton array; additional
 * audiences are not configured as trusted. An azp, if present, must be this client.
 * Time is Unix seconds with no implicit clock tolerance or token-age policy.
 */
export async function verifyIdToken(
  token: string,
  trust: OidcRpTrust,
  expectedNonce: string,
  now: number,
): Promise<HumanIdentity> {
  validateTrust(trust);
  if (!nonempty(expectedNonce) || !Number.isFinite(now) || now < 0) {
    throw new InvalidIdTokenError("invalid verification context");
  }
  let claims: Readonly<Record<string, unknown>>;
  try {
    claims = (await verifyJws(token, { keys: trust.keys, algorithms: trust.algorithms, typ: "JWT" })).payload;
  } catch {
    // Do not expose untrusted token contents or provider errors to logs/callers.
    throw new InvalidIdTokenError("invalid ID token signature or encoding", 'verification-signature');
  }
  const audience = claims["aud"];
  const validAudience = audience === trust.clientId ||
    (Array.isArray(audience) && audience.length === 1 && audience[0] === trust.clientId);
  if (claims["iss"] !== trust.issuer) {
    const stage = claims["iss"] === 'accounts.google.com' ? 'verification-iss-google-bare'
      : claims["iss"] === 'https://accounts.google.com' ? 'verification-iss-google-https' : 'verification-iss';
    throw new InvalidIdTokenError("ID token issuer does not match", stage);
  }
  if (!nonempty(claims["sub"])) {
    throw new InvalidIdTokenError("ID token subject is invalid", 'verification-sub');
  }
  if (!validAudience) {
    throw new InvalidIdTokenError("ID token audience does not match", 'verification-aud');
  }
  if (Object.hasOwn(claims, "azp") && claims["azp"] !== trust.clientId) {
    throw new InvalidIdTokenError("ID token authorized party does not match", 'verification-azp');
  }
  if (!Object.hasOwn(claims, "hd")) {
    throw new InvalidIdTokenError("ID token hosted domain is missing", 'verification-hd-missing');
  }
  if (claims["hd"] !== trust.hostedDomain) {
    throw new InvalidIdTokenError("ID token hosted domain does not match", 'verification-hd-mismatch');
  }
  if (claims["nonce"] !== expectedNonce) {
    throw new InvalidIdTokenError("ID token nonce does not match", 'verification-nonce');
  }
  const exp = claims["exp"];
  const iat = claims["iat"];
  const nbf = claims["nbf"];
  if (
    !numericDate(exp) || !numericDate(iat) || exp <= now || iat > now || iat >= exp ||
    (Object.hasOwn(claims, "nbf") && (!numericDate(nbf) || nbf > now || nbf >= exp))
  ) {
    throw new InvalidIdTokenError("ID token time claims are invalid", 'verification-time');
  }
  return { issuer: trust.issuer, subject: claims["sub"] };
}

/** Exact pair matching only. Missing or ambiguous records do not select a Human. */
export function findHumanPrincipal(
  identity: HumanIdentity,
  principals: readonly HumanPrincipal[],
): HumanPrincipal | undefined {
  if (!nonempty(identity.issuer) || !nonempty(identity.subject)) return undefined;
  const matches = principals.filter((principal) =>
    principal.identity.issuer === identity.issuer && principal.identity.subject === identity.subject);
  return matches.length === 1 ? matches[0] : undefined;
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function numericDate(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function validateTrust(trust: OidcRpTrust): void {
  let issuer: URL;
  try {
    issuer = new URL(trust.issuer);
  } catch {
    throw new InvalidIdTokenError("RP trust is not configured");
  }
  if (
    issuer.protocol !== "https:" || issuer.username !== "" || issuer.password !== "" ||
    issuer.search !== "" || issuer.hash !== "" ||
    !nonempty(trust.clientId) || !nonempty(trust.hostedDomain) ||
    !Array.isArray(trust.algorithms) || trust.algorithms.length === 0 ||
    trust.algorithms.some((alg) => alg !== "RS256" && alg !== "Ed25519") ||
    !Array.isArray(trust.keys) || trust.keys.length === 0 ||
    trust.keys.some((key) => !nonempty(key.kid) || !trust.algorithms.includes(key.alg)) ||
    new Set(trust.keys.map((key) => key.kid)).size !== trust.keys.length
  ) {
    throw new InvalidIdTokenError("RP trust is not configured");
  }
}
