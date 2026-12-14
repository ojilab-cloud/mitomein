import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { parseDictionary } from "@mitomein/structured-fields";
import { selectSignature, signatureBase, verifyMlDsa65, verifyMlDsa65Request } from "../src/index.js";

const vectors = JSON.parse(readFileSync(new URL("./acvp/ml-dsa-65-sigver.json", import.meta.url), "utf8")) as {
  tests: { tcId: number; pk: string; message: string; signature: string; context: string; testPassed: boolean }[];
};
const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, "hex"));
const pair = (name = "ML-DSA-65") => crypto.subtle.generateKey(name, false, ["sign", "verify"]) as Promise<CryptoKeyPair>;
const importVectorKey = (pk: string) => {
  const jwk = { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(pk, "hex").toString("base64url") };
  return crypto.subtle.importKey("jwk", jwk, "ML-DSA-65", false, ["verify"]);
};

// This suite intentionally requires actual runtime ML-DSA support: unsupported runtimes must not skip it.
describe("NIST ACVP FIPS 204 ML-DSA-65 sigVer (external, pure)", () => {
  it.each(vectors.tests)("matches tcId $tcId (expected $testPassed)", async (vector) => {
    const key = await importVectorKey(vector.pk);
    expect(await verifyMlDsa65(key, bytes(vector.signature), bytes(vector.message), bytes(vector.context))).toBe(vector.testPassed);
  });

  it.each(vectors.tests.filter((v) => v.testPassed))("rejects tcId $tcId with the wrong (empty) HTTP context", async (vector) => {
    const key = await importVectorKey(vector.pk);
    expect(await verifyMlDsa65(key, bytes(vector.signature), bytes(vector.message))).toBe(false);
  });
});

describe("ML-DSA-65 HTTP signature verification", () => {
  const request = { method: "POST", url: "https://broker.example/v1/requests", headers: new Headers({ "content-digest": "sha-256=:AA==:" }) };
  const input = '("@method" "@target-uri" "content-digest");alg="ml-dsa-65";keyid="trusted-key";tag="mitomein-v1";created=100;expires=200;nonce="once"';

  async function signed(value = input, algorithm: string | Algorithm = "ML-DSA-65") {
    const keys = await pair();
    const selected = selectSignature(parseDictionary(`sig=${value}`), parseDictionary("sig=:AA==:"), "sig");
    if (!selected) throw new Error("missing test signature");
    const components = selected.input.items.map((item) => String(item.value.value));
    const base = signatureBase(request, components, selected.input);
    if (base === undefined) throw new Error("missing test base");
    const signature = new Uint8Array(await crypto.subtle.sign(algorithm, keys.privateKey, new TextEncoder().encode(base)));
    return { keys, selected: { ...selected, signature }, base };
  }

  it("verifies empty-context signatures and rejects changed method, URL, header, signature and key", async () => {
    const { keys, selected } = await signed();
    expect(await verifyMlDsa65Request(keys.publicKey, request, selected)).toBe(true);
    expect(await verifyMlDsa65Request(keys.publicKey, { ...request, method: "GET" }, selected)).toBe(false);
    expect(await verifyMlDsa65Request(keys.publicKey, { ...request, url: "https://attacker.example/v1/requests" }, selected)).toBe(false);
    expect(await verifyMlDsa65Request(keys.publicKey, { ...request, headers: new Headers() }, selected)).toBe(false);
    const changed = new Uint8Array(selected.signature);
    changed[0] = (changed[0] ?? 0) ^ 1;
    expect(await verifyMlDsa65Request(keys.publicKey, request, { ...selected, signature: changed })).toBe(false);
    expect(await verifyMlDsa65Request((await pair()).publicKey, request, selected)).toBe(false);
    expect(await verifyMlDsa65Request(keys.privateKey, request, selected)).toBe(false);
    expect(await verifyMlDsa65Request(keys.publicKey, request, { ...selected, signature: new Uint8Array(3308) })).toBe(false);
  });

  it.each(["ecdsa-p384-sha384", "rsa-pss-sha512", "ML-DSA-65", "ml-dsa-44", "unknown"])("rejects request alg %s even with a valid ML-DSA signature", async (alg) => {
    const { keys, selected } = await signed(input.replace('alg="ml-dsa-65"', `alg="${alg}"`));
    expect(await verifyMlDsa65Request(keys.publicKey, request, selected)).toBe(false);
  });

  it("rejects missing alg and nonempty context", async () => {
    const missing = await signed(input.replace(';alg="ml-dsa-65"', ""));
    expect(await verifyMlDsa65Request(missing.keys.publicKey, request, missing.selected)).toBe(false);
    const algorithm = { name: "ML-DSA-65", context: new Uint8Array([1]) };
    const { keys, selected } = await signed(input, algorithm);
    expect(await verifyMlDsa65Request(keys.publicKey, request, selected)).toBe(false);
  });

  it("never dispatches to ECDSA, Ed25519, or another ML-DSA parameter set", async () => {
    const { selected } = await signed();
    const ecdsa = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"]) as CryptoKeyPair;
    for (const key of [ecdsa.publicKey, (await pair("Ed25519")).publicKey, (await pair("ML-DSA-44")).publicKey]) {
      expect(await verifyMlDsa65Request(key, request, selected)).toBe(false);
    }
  });

  it.each([
    '("@method";sf);alg="ml-dsa-65"',
    '("@path");alg="ml-dsa-65"',
    '("Content-Digest");alg="ml-dsa-65"',
    '("@method" "@method");alg="ml-dsa-65"',
    '(1);alg="ml-dsa-65"',
  ])("rejects unsupported component semantics: %s", async (value) => {
    const selected = selectSignature(parseDictionary(`sig=${value}`), parseDictionary("sig=:AA==:"), "sig");
    if (!selected) throw new Error("missing test signature");
    expect(await verifyMlDsa65Request((await pair()).publicKey, request, selected)).toBe(false);
  });

  it("fails closed when the runtime rejects verification", async () => {
    const { keys, selected, base } = await signed();
    const spy = vi.spyOn(crypto.subtle, "verify").mockRejectedValueOnce(new Error("unavailable"));
    try {
      expect(await verifyMlDsa65(keys.publicKey, selected.signature, base)).toBe(false);
    } finally {
      spy.mockRestore();
    }
    expect(await verifyMlDsa65(keys.publicKey, selected.signature, base, new Uint8Array(256))).toBe(false);
  });
});
