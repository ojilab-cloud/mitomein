import { parseDictionary } from "@mitomein/structured-fields";
import { selectSignature, signatureBase, verifyMlDsa65Request } from "../src/index.js";
import { jwkThumbprint } from "../../jwk-thumbprint/src/index.js";
import { verifyDigest } from "../../digest-fields/src/index.js";

export type FixtureCase = {
  name: string;
  method: string;
  targetUri: string;
  body: string | null;
  contentDigest: string | null;
  signatureInput: string;
  signature: string;
  signatureBase: string;
  valid: boolean;
};
export type Fixtures = {
  publicJwk: { kty: string; alg: string; pub: string };
  keyId: string;
  cases: FixtureCase[];
};

function check(condition: boolean, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

// Test-only verification of the fixed Rust profile, not a Broker authentication API.
async function inspect(fixture: FixtureCase, fixtures: Fixtures, key: CryptoKey) {
  const headers = new Headers();
  if (fixture.contentDigest !== null) headers.set("content-digest", fixture.contentDigest);
  const request = { method: fixture.method, url: fixture.targetUri, headers };
  const selected = selectSignature(parseDictionary(fixture.signatureInput), parseDictionary(fixture.signature), "sig1");
  check(selected !== undefined, `${fixture.name}: signature fields`);
  const components = selected.input.items.map((item) => String(item.value.value));
  check(signatureBase(request, components, selected.input) === fixture.signatureBase, `${fixture.name}: reconstructed base`);
  const param = (name: string) => selected.input.params.find(([key]) => key === name)?.[1];
  const keyId = param("keyid");
  const tag = param("tag");
  const expectedComponents = fixture.body === null ? ["@method", "@target-uri"] : ["@method", "@target-uri", "content-digest"];
  const profile = JSON.stringify(components) === JSON.stringify(expectedComponents)
    && keyId?.type === "string" && keyId.value === fixtures.keyId
    && tag?.type === "string" && tag.value === "mitomein-v1";
  let digest = fixture.body === null && fixture.contentDigest === null;
  if (fixture.body !== null && fixture.contentDigest !== null) {
    const dictionary = parseDictionary(fixture.contentDigest);
    const value = dictionary[0]?.[1];
    digest = dictionary.length === 1 && dictionary[0]?.[0] === "sha-256"
      && value?.kind === "item" && value.value.type === "bytes" && value.params.length === 0
      && await verifyDigest("sha-256", value.value.value, new TextEncoder().encode(fixture.body));
  }
  // Always exercise crypto, including cases that already fail digest or profile checks.
  const signature = await verifyMlDsa65Request(key, request, selected);
  return { accepted: profile && digest && signature, profile, digest, signature };
}

export async function runInterop(fixtures: Fixtures) {
  check(await jwkThumbprint(fixtures.publicJwk) === fixtures.keyId, "Rust AKP thumbprint mismatch");
  // Keep import failures visible rather than turning unsupported runtime crypto into a passing negative test.
  const key = await crypto.subtle.importKey("jwk", fixtures.publicJwk, "ML-DSA-65", false, ["verify"]);
  const results = [];
  for (const fixture of fixtures.cases) {
    const result = await inspect(fixture, fixtures, key);
    check(result.accepted === fixture.valid, `${fixture.name}: expected accepted=${fixture.valid}, got ${JSON.stringify(result)}`);
    if (fixture.valid) check(result.signature && result.digest && result.profile, `${fixture.name}: positive checks`);
    if (fixture.name === "reject-body") check(!result.digest && result.signature, "body alteration must fail the digest despite an intact signature");
    results.push({ name: fixture.name, ...result });
  }
  check(fixtures.cases.filter((fixture) => fixture.valid).length === 3, "expected three positive Rust fixtures");
  check(fixtures.cases.filter((fixture) => !fixture.valid).length === 6, "expected six tampered Rust fixtures");
  const positive = fixtures.cases.find((fixture) => fixture.valid && fixture.body !== null);
  check(positive !== undefined, "missing POST fixture");
  // Distinguish a changed keyid from a genuinely different, well-formed ML-DSA public key.
  const altered = { ...fixtures.publicJwk, pub: (fixtures.publicJwk.pub[0] === "A" ? "B" : "A") + fixtures.publicJwk.pub.slice(1) };
  check(await jwkThumbprint(altered) !== fixtures.keyId, "different key thumbprint");
  const wrongKey = await crypto.subtle.importKey("jwk", altered, "ML-DSA-65", false, ["verify"]);
  const wrongKeyResult = await inspect(positive, fixtures, wrongKey);
  check(!wrongKeyResult.signature && !wrongKeyResult.accepted, "different public key must reject the unchanged signature");
  results.push({ name: "different-public-key", ...wrongKeyResult });
  return { thumbprint: fixtures.keyId, results };
}
