import { expect, it } from "vitest";
import { base64urlEncode } from "@mitomein/base64url";
import { InvalidJwkError, jwkThumbprint } from "../src/index.js";

const pub = base64urlEncode(new Uint8Array(1952));
const key = { kty: "AKP", alg: "ML-DSA-65", pub };

it("hashes exactly alg, kty, pub in RFC 9964 / RFC 7638 order", async () => {
  // Independently computed with Python hashlib.sha256 over the compact canonical JSON.
  const expected = "bFUn9j2_niUjda0r8RQHTZlaOJoNgYzOOLOiV5T4dd4";
  expect(await jwkThumbprint(key)).toBe(expected);
  expect(await jwkThumbprint({ pub, kty: "AKP", alg: "ML-DSA-65", kid: "ignored", priv: "ignored", ext: true, use: "sig" })).toBe(expected);
});

it.each([
  { ...key, alg: undefined },
  { ...key, alg: "ml-dsa-65" },
  { ...key, alg: "ML-DSA-44" },
  { ...key, alg: "ecdsa-p384-sha384" },
  { ...key, pub: undefined },
  { ...key, pub: 1 },
  { ...key, pub: "" },
  { ...key, pub: `${pub}=` },
  { ...key, pub: base64urlEncode(new Uint8Array(1951)) },
  { ...key, pub: base64urlEncode(new Uint8Array(1953)) },
])("rejects malformed or unsupported AKP keys: %j", async (value) => {
  await expect(jwkThumbprint(value)).rejects.toBeInstanceOf(InvalidJwkError);
});

it("identifies actual exported ML-DSA-65 AKP public keys", async () => {
  const keys = await crypto.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]) as CryptoKeyPair;
  const exported = await crypto.subtle.exportKey("jwk", keys.publicKey);
  expect(await jwkThumbprint(exported)).toMatch(/^[A-Za-z0-9_-]{43}$/);
});
