// RFC 7638 SHA-256 thumbprints for RFC 8037 Ed25519, RFC 7518 RSA, and RFC 9964 ML-DSA-65 AKP keys.
// The supported shapes are a deliberate subset: other key types and curves are rejected, not hashed.
import { InvalidBase64urlError, base64urlDecode } from "@mitomein/base64url";
import { sha256Base64url } from "./sha256.js";

// RFC 8032 §5.1.5: an Ed25519 public key is 32 bytes.
const ED25519_PUBLIC_KEY_BYTES = 32;

/** Thrown when a JWK is not one of the key shapes this package supports. */
export class InvalidJwkError extends Error {
  override readonly name = "InvalidJwkError";
}

/**
 * Computes the RFC 7638 JWK thumbprint (SHA-256, unpadded base64url).
 *
 * Only the required members enter the hash, in lexicographic order and without whitespace (RFC 7638 §3.2,
 * §3.3): `crv`, `kty`, `x` for Ed25519 (RFC 8037 §2) and `e`, `kty`, `n` for RSA. Other members such as `alg`,
 * `use`, `kid`, and the private `d` are ignored, so a private JWK and its public half share one kid.
 * AKP requires `alg`, `kty`, `pub` (RFC 9964); only ML-DSA-65 is supported and private `priv` is ignored.
 *
 * @param jwk The parsed JWK, untrusted.
 * @returns The 43-character thumbprint.
 * @throws {InvalidJwkError} The value is not an object; `kty` is not `OKP`, `RSA`, or `AKP`; an OKP key's `crv` is not
 *   `Ed25519`; a required member is missing, not a string, or not canonical base64url; an Ed25519 `x` is not
 *   32 bytes; AKP is not ML-DSA-65 with a 1952-byte public key; or `alg` is the deprecated `EdDSA`.
 */
export async function jwkThumbprint(jwk: unknown): Promise<string> {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
    throw new InvalidJwkError("JWK is not an object");
  }
  const members = jwk as Readonly<Record<string, unknown>>;
  if (members["alg"] === "EdDSA") {
    throw new InvalidJwkError("alg EdDSA is rejected; Ed25519 keys use alg Ed25519");
  }
  // Keys are inserted in lexicographic order; JSON.stringify keeps insertion order for string keys.
  switch (members["kty"]) {
    case "OKP": {
      if (members["crv"] !== "Ed25519") {
        throw new InvalidJwkError("unsupported OKP curve");
      }
      const x = requireBase64urlMember(members, "x");
      if (x.length !== ED25519_PUBLIC_KEY_BYTES) {
        throw new InvalidJwkError("Ed25519 x is not 32 bytes");
      }
      return sha256Base64url(JSON.stringify({ crv: "Ed25519", kty: "OKP", x: members["x"] }));
    }
    case "AKP": {
      if (members["alg"] !== "ML-DSA-65") {
        throw new InvalidJwkError("unsupported AKP algorithm");
      }
      const pub = requireBase64urlMember(members, "pub");
      if (pub.length !== 1952) {
        throw new InvalidJwkError("ML-DSA-65 pub is not 1952 bytes");
      }
      return sha256Base64url(JSON.stringify({ alg: "ML-DSA-65", kty: "AKP", pub: members["pub"] }));
    }
    case "RSA": {
      requireBase64urlMember(members, "e");
      requireBase64urlMember(members, "n");
      return sha256Base64url(JSON.stringify({ e: members["e"], kty: "RSA", n: members["n"] }));
    }
    default:
      throw new InvalidJwkError("unsupported kty");
  }
}

function requireBase64urlMember(members: Readonly<Record<string, unknown>>, name: string): Uint8Array {
  const value = members[name];
  if (typeof value !== "string") {
    throw new InvalidJwkError(`JWK member ${name} is missing or not a string`);
  }
  try {
    return base64urlDecode(value);
  } catch (error) {
    if (error instanceof InvalidBase64urlError) {
      throw new InvalidJwkError(`JWK member ${name} is not canonical base64url`, { cause: error });
    }
    throw error;
  }
}
