import { beforeAll, describe, expect, it } from "vitest";
import { signJwt, type JwsSigningKey } from "@mitomein/jws";
import { createOpKey } from "./support/fake-op.js";
import { findHumanPrincipal, InvalidIdTokenError, verifyIdToken, type OidcRpTrust } from "../src/http/oidc-rp.js";

// An in-process fake OP: ephemeral keys and signed claims, without Google or HTTP.
const now = 2_000_000_000;
const nonce = "pending-login-nonce";
let signingKey: JwsSigningKey;
let otherKey: JwsSigningKey;
let trust: OidcRpTrust;
const claims = () => ({
  iss: "https://fake-op.example", sub: "stable-subject", aud: "broker-client",
  hd: "workspace.example", nonce, iat: now - 10, exp: now + 300,
});

beforeAll(async () => {
  const pair = await createOpKey("fake-op-key");
  const other = await createOpKey("fake-op-key");
  signingKey = pair.signingKey;
  otherKey = other.signingKey;
  trust = {
    issuer: claims().iss, clientId: claims().aud, hostedDomain: claims().hd,
    algorithms: ["RS256"], keys: [{ kid: signingKey.kid, alg: "RS256", publicKey: pair.publicKey }],
  };
});

async function verify(payload: object, config = trust, expectedNonce = nonce, time = now) {
  return verifyIdToken(await signJwt(signingKey, "JWT", payload), config, expectedNonce, time);
}

describe("OIDC RP verification against a fake OP", () => {
  it("returns only issuer and subject, without requiring email or profile claims", async () => {
    expect(await verify(claims())).toEqual({ issuer: trust.issuer, subject: "stable-subject" });
  });

  it('rejects the Google bare issuer rather than accepting it as an HTTPS issuer alias', async () => {
    const googleTrust = { ...trust, issuer: 'https://accounts.google.com' };
    await expect(verify({ ...claims(), iss: 'accounts.google.com' }, googleTrust))
      .rejects.toBeInstanceOf(InvalidIdTokenError);
    expect(await verify({ ...claims(), iss: googleTrust.issuer }, googleTrust))
      .toEqual({ issuer: googleTrust.issuer, subject: 'stable-subject' });
  });

  it("accepts a singleton audience array and a matching authorized party", async () => {
    expect(await verify({ ...claims(), aud: [trust.clientId], azp: trust.clientId })).toEqual({
      issuer: trust.issuer, subject: "stable-subject",
    });
  });

  const badClaims: [string, string, unknown][] = [
    ["issuer", "iss", "https://other-op.example"],
    ["issuer alias", "iss", "https://fake-op.example/"],
    ["audience", "aud", "other-client"],
    ["audience array", "aud", ["other-client"]],
    ["untrusted additional audience", "aud", ["broker-client", "other-client"]],
    ["empty audience array", "aud", []],
    ["authorized party", "azp", "other-client"],
    ["null authorized party", "azp", null],
    ["hosted domain", "hd", "other.example"],
    ["hosted domain case mismatch", "hd", "Workspace.example"],
    ["nonce", "nonce", "other-login"],
    ["expired", "exp", now - 1],
    ["expiry boundary", "exp", now],
    ["expiry type", "exp", String(now + 300)],
    ["future issuance", "iat", now + 1],
    ["issuance type", "iat", null],
    ["future not-before", "nbf", now + 1],
    ["not-before type", "nbf", "later"],
    ["empty subject", "sub", ""],
    ["subject type", "sub", 123],
  ];
  it.each(badClaims)("rejects %s", async (_label, claim, value) => {
    await expect(verify({ ...claims(), [claim]: value })).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it.each(["iss", "sub", "aud", "hd", "nonce", "exp", "iat"])("rejects missing %s", async (claim) => {
    const payload: Record<string, unknown> = claims();
    delete payload[claim];
    await expect(verify(payload)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it("rejects a different key even with the trusted key identifier", async () => {
    const token = await signJwt(otherKey, "JWT", claims());
    await expect(verifyIdToken(token, trust, nonce, now)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it("rejects a correctly signed token when its algorithm is not allowed for this OP", async () => {
    const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const key: JwsSigningKey = { kid: "ed-key", alg: "Ed25519", privateKey: pair.privateKey };
    const token = await signJwt(key, "JWT", claims());
    // Even a key present in the supplied trust set cannot enable a disallowed algorithm.
    await expect(verifyIdToken(token, {
      ...trust, keys: [...trust.keys, { kid: key.kid, alg: key.alg, publicKey: pair.publicKey }],
    }, nonce, now)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it('does not enable ML-DSA-65 for OIDC even if a caller supplies its key and allowlist', async () => {
    const pair = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
    const key: JwsSigningKey = { alg: 'ML-DSA-65', kid: 'da', privateKey: pair.privateKey };
    const token = await signJwt(key, 'JWT', claims());
    await expect(verifyIdToken(token, { ...trust, algorithms: ['ML-DSA-65'],
      keys: [{ alg: 'ML-DSA-65', kid: 'da', publicKey: pair.publicKey }] }, nonce, now)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it("rejects payload modification without a new signature", async () => {
    const token = await signJwt(signingKey, "JWT", claims());
    const parts = token.split(".");
    parts[1] = Buffer.from(JSON.stringify({ ...claims(), sub: "attacker" })).toString("base64url");
    await expect(verifyIdToken(parts.join("."), trust, nonce, now)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it("rejects unknown key identifiers and token types", async () => {
    for (const token of [await signJwt({ ...signingKey, kid: "unknown" }, "JWT", claims()),
      await signJwt(signingKey, "at+jwt", claims())]) {
      await expect(verifyIdToken(token, trust, nonce, now)).rejects.toBeInstanceOf(InvalidIdTokenError);
    }
  });

  it.each(["none", "HS256", "PS256", "EdDSA", "Ed25519"])("rejects unconfigured algorithm %s", async (alg) => {
    const header = Buffer.from(JSON.stringify({ alg, kid: signingKey.kid, typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify(claims())).toString("base64url");
    await expect(verifyIdToken(`${header}.${payload}.AA`, trust, nonce, now)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it.each([
    { clientId: "" }, { hostedDomain: "" }, { issuer: "" }, { issuer: "http://fake-op.example" },
    { algorithms: [] }, { keys: [] },
  ])("fails closed when trust configuration is missing: %j", async (override) => {
    await expect(verify(claims(), { ...trust, ...override })).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it("rejects invalid caller context", async () => {
    await expect(verify(claims(), trust, "")).rejects.toBeInstanceOf(InvalidIdTokenError);
    await expect(verify(claims(), trust, nonce, Number.NaN)).rejects.toBeInstanceOf(InvalidIdTokenError);
  });

  it("matches the exact existing identity and never links by email", async () => {
    const principal = { id: "human-1", identity: { issuer: trust.issuer, subject: "stable-subject" } };
    const principals = [principal];
    for (const email of [undefined, "old@workspace.example", "new@workspace.example"]) {
      const identity = await verify({ ...claims(), email });
      expect(findHumanPrincipal(identity, principals)).toBe(principal);
    }
    const differentSubject = await verify({ ...claims(), sub: "other-subject", email: "old@workspace.example" });
    expect(findHumanPrincipal(differentSubject, principals)).toBeUndefined();
    expect(findHumanPrincipal({ ...principal.identity, issuer: "https://another.example" }, principals)).toBeUndefined();
    expect(findHumanPrincipal(principal.identity, [])).toBeUndefined();
    expect(findHumanPrincipal(principal.identity, [principal, { ...principal, id: "ambiguous" }])).toBeUndefined();
  });
});
