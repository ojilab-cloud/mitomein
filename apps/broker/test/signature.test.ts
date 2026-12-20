import { readFileSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import { migratedSqlite, sqliteAdapter } from "./support/sqlite.js";
import { createSigner, signRequest, type SigningOptions } from "./support/signer.js";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createBroker } from "../src/app.js";
import { verifyProfile, verifySignedRequest, verifyWithKey } from "../src/http/signature.js";

interface FixtureCase {
  name: string; method: string; targetUri: string; body: string | null; contentDigest: string | null;
  signatureInput: string; signature: string; valid: boolean; nonce: string;
}
const fixtures = JSON.parse(readFileSync(new URL("../../../fixtures/httpsig/requests.json", import.meta.url), "utf8")) as {
  publicJwk: JsonWebKey; keyId: string; cases: FixtureCase[];
};
const now = 1800000000;
const config = { publicOrigin: "https://broker.example", clockSkewSeconds: 5, maxValiditySeconds: 60 };
const databases: DatabaseSync[] = [];
let keys: CryptoKeyPair;
let publicJwk: JsonWebKey;
let keyId: string;
beforeAll(async () => {
  ({ keys, publicJwk, keyId } = await createSigner());
});
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

function setup(jwk: unknown = publicJwk, thumbprint = keyId, kind = "cli", algorithm = "ml-dsa-65") {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at, revoked_at)
      VALUES ('cli', 'human', '${kind}', ${now + 1000}, NULL);`);
  db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, ?, ?, NULL)")
    .run(JSON.stringify(jwk), thumbprint, algorithm, now + 1000);
  const database = sqliteAdapter(db);
  return { db, dependencies: { database, signature: config } };
}
function nonceCount(db: DatabaseSync) { return db.prepare("SELECT count(*) AS n FROM used_nonces").get()!['n']; }

async function signed(options: SigningOptions = {}) {
  return signRequest(keys.privateKey, keyId, now, options);
}

function rustRequest(fixture: typeof fixtures.cases[number]) {
  const headers = new Headers({ "signature-input": fixture.signatureInput, signature: fixture.signature });
  if (fixture.contentDigest !== null) headers.set("content-digest", fixture.contentDigest);
  return new Request(fixture.targetUri, { method: fixture.method, headers, ...(fixture.body !== null ? { body: fixture.body } : {}) });
}

describe("signature profile and supplied-key verification", () => {
  it("verifies before a session exists, preserves the body, and leaves replay handling to the caller", async () => {
    const { db, dependencies } = setup();
    db.exec("DELETE FROM workload_sessions");
    const request = await signed({ method: "POST", body: "{}" });
    const profile = verifyProfile(request, config, now);
    expect(profile.ok).toBe(true);
    if (!profile.ok) throw new Error("Expected a valid profile");
    expect(profile.selected).toMatchObject({ keyId, nonce: "nonce", retainUntil: now + 65 });
    expect(await verifyWithKey(request, profile.selected, publicJwk)).toEqual({ ok: true });
    expect(await verifyWithKey(request, profile.selected, publicJwk)).toEqual({ ok: true });
    expect(nonceCount(db)).toBe(0);
    expect(await request.clone().text()).toBe("{}");

    // Composing session authentication still requires a registered session.
    expect(await verifySignedRequest(request, dependencies, now)).toEqual({ ok: false, status: 401 });
  });

  it("rejects a supplied key whose Thumbprint does not match keyid", async () => {
    const request = await signed();
    const profile = verifyProfile(request, config, now);
    if (!profile.ok) throw new Error("Expected a valid profile");
    expect(await verifyWithKey(request, profile.selected, fixtures.publicJwk)).toEqual({ ok: false, status: 401 });
  });

  it("rejects a signature from a different key even when the supplied key matches keyid", async () => {
    const params = `;created=${now};expires=${now + 60};nonce="nonce";keyid="${fixtures.keyId}";alg="ml-dsa-65";tag="mitomein-v1"`;
    const request = await signed({ params });
    const profile = verifyProfile(request, config, now);
    if (!profile.ok) throw new Error("Expected a valid profile");
    expect(await verifyWithKey(request, profile.selected, fixtures.publicJwk)).toEqual({ ok: false, status: 401 });
  });

  it("rejects body tampering independently of the unchanged signature", async () => {
    const original = await signed({ method: "POST", body: "{}" });
    const request = new Request(original.url, { method: "POST", headers: original.headers, body: "{\"changed\":true}" });
    const profile = verifyProfile(request, config, now);
    if (!profile.ok) throw new Error("Expected a valid profile");
    expect(await verifyWithKey(request, profile.selected, publicJwk)).toEqual({ ok: false, status: 401 });
  });

  it.each([undefined, {}, { ...config, clockSkewSeconds: -1 }])("fails closed on profile configuration %j", configuration => {
    expect(verifyProfile(new Request("https://broker.example/v1/session"), configuration, now)).toEqual({ ok: false, status: 503 });
  });
});

describe("temporary signed-request denial diagnostics", () => {
  beforeEach(() => { vi.spyOn(console, "warn").mockImplementation(() => {}); });
  afterEach(() => { vi.restoreAllMocks(); });

  it.each([
    ["profile-origin", { url: "https://other.example/v1/session" }],
    ["profile-parameters", { params: `;created=${now};expires=${now + 60};nonce="nonce";keyid="key";alg="other";tag="mitomein-v1"` }],
    ["profile-time", { created: now + 6 }],
    ["profile-components", { components: ["@method"] }],
    ["profile-body", { method: "POST" }],
    ["profile-digest-coverage", { method: "POST", body: "private-body", components: ["@method", "@target-uri"] }],
    ["key-digest", { method: "POST", body: "private-body", digest: "sha-256=:AA==:" }],
  ] satisfies [string, SigningOptions][])('logs only the fixed stage %s and keeps the 401 response', async (stage, options) => {
    const { db, dependencies } = setup();
    const response = await createBroker({ ...dependencies, now: () => now,
      signedRoutes: [{ method: "POST", matches: path => path === "/v1/session", handle: () => new Response("unreachable") }],
    }).fetch(await signed(options));
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ title: "Unauthorized", status: 401 });
    expect(console.warn).toHaveBeenCalledExactlyOnceWith(`signed-request-denied:${stage}`);
    expect(nonceCount(db)).toBe(0);
  });

  it.each([
    ["signature-input", null, "profile-signature-input-missing"],
    ["signature", null, "profile-signature-missing"],
    ["signature", "other=:AA==:", "profile-labels"],
    ["signature", "sig1=1", "profile-selection"],
    ["signature-input", '("private-header-value")', "profile-fields"],
    ["signature-input", 'sig1=("@method" "@target-uri")', "profile-parameter-count"],
    ["signature", `sig1=:${Buffer.alloc(3309).toString("base64")}:`, "key-signature"],
  ])("does not log the %s header value (%s)", async (header, value, stage) => {
    const { db, dependencies } = setup();
    const request = await signed();
    request.headers.set("authorization", "Bearer private-token");
    request.headers.set("cf-connecting-ip", "192.0.2.1");
    if (value === null) request.headers.delete(header);
    else request.headers.set(header, value);
    expect(await verifySignedRequest(request, dependencies, now)).toEqual({ ok: false, status: 401 });
    expect(console.warn).toHaveBeenCalledExactlyOnceWith(`signed-request-denied:${stage}`);
    expect(nonceCount(db)).toBe(0);
  });

  it.each([
    ["session-lookup", null],
    ["session-fields", "private-invalid-json"],
    ["key-profile", "{}"],
    ["key-fields", '{"kty":"AKP","alg":"ML-DSA-65","pub":"private-invalid-key"}'],
  ])("logs only %s for session and key failures", async (stage, storedKey) => {
    const { db, dependencies } = setup();
    db.exec("DELETE FROM workload_sessions");
    if (storedKey !== null) {
      db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
        .run(storedKey, keyId, now + 1000);
    }
    expect(await verifySignedRequest(await signed(), dependencies, now)).toEqual({ ok: false, status: 401 });
    expect(console.warn).toHaveBeenCalledExactlyOnceWith(`signed-request-denied:${stage}`);
    expect(nonceCount(db)).toBe(0);
  });

  it("does not log successful authentication, replay conflicts, or unavailable dependencies", async () => {
    const { db, dependencies } = setup();
    const request = await signed();
    expect((await verifySignedRequest(request, dependencies, now)).ok).toBe(true);
    expect(await verifySignedRequest(request, dependencies, now)).toEqual({ ok: false, status: 409 });
    expect(await verifySignedRequest(request, {}, now)).toEqual({ ok: false, status: 503 });
    expect(await verifySignedRequest(request, { ...dependencies, signature: undefined }, now)).toEqual({ ok: false, status: 503 });
    expect(console.warn).not.toHaveBeenCalled();
    expect(nonceCount(db)).toBe(1);
  });

  it("preserves denial when the diagnostic sink throws, without consuming a nonce", async () => {
    vi.mocked(console.warn).mockImplementation(() => { throw new Error("private-sink-error"); });
    const { db, dependencies } = setup();
    expect(await verifySignedRequest(new Request("https://broker.example/v1/session"), dependencies, now)).toEqual({ ok: false, status: 401 });
    expect(console.warn).toHaveBeenCalledExactlyOnceWith("signed-request-denied:profile-signature-input-missing");
    expect(nonceCount(db)).toBe(0);
  });
});

describe("signed Broker session boundary", () => {
  it("accepts the three Rust fixtures and rejects all six tamperings with isolated sessions", async () => {
    for (const fixture of fixtures.cases) {
      const { db, dependencies } = setup(fixtures.publicJwk, fixtures.keyId);
      const result = await verifySignedRequest(rustRequest(fixture), dependencies, now);
      expect(result.ok, fixture.name).toBe(fixture.valid);
      expect(nonceCount(db), fixture.name).toBe(fixture.valid ? 1 : 0);
    }
  });

  it("returns only authenticated session metadata, no Grant or credentials", async () => {
    const { db, dependencies } = setup();
    const broker = createBroker({ ...dependencies, now: () => now });
    const response = await broker.fetch(await signed());
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({ workloadSessionId: "ws", humanSessionId: "cli", humanId: "human", keyThumbprint: keyId, expiresAt: now + 1000 });
    expect(db.prepare("SELECT count(*) AS n FROM grants").get()!['n']).toBe(0);
  });

  it.each([
    [now + 200, now + 900],
    [now + 900, now + 200],
  ])("exposes the earlier Workload or Human expiry (%s, %s)", async (workloadExpiry, humanExpiry) => {
    const { db, dependencies } = setup();
    db.prepare("UPDATE workload_sessions SET expires_at = ?").run(workloadExpiry);
    db.prepare("UPDATE human_sessions SET expires_at = ?").run(humanExpiry);
    const response = await createBroker({ ...dependencies, now: () => now }).fetch(await signed());
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ expiresAt: Math.min(workloadExpiry, humanExpiry) });
  });

  it.each([
    ["missing tag", (p: string) => p.replace(';tag="mitomein-v1"', '')],
    ["wrong tag", (p: string) => p.replace('mitomein-v1', 'other-v1')],
    ["missing nonce", (p: string) => p.replace(';nonce="nonce"', '')],
    ["empty nonce", (p: string) => p.replace(';nonce="nonce"', ';nonce=""')],
    ["missing created", (p: string) => p.replace(`;created=${now}`, '')],
    ["missing expires", (p: string) => p.replace(`;expires=${now + 60}`, '')],
    ["missing keyid", (p: string) => p.replace(`;keyid="${keyId}"`, '')],
    ["missing algorithm", (p: string) => p.replace(';alg="ml-dsa-65"', '')],
    ["wrong algorithm", (p: string) => p.replace('ml-dsa-65', 'ecdsa-p384-sha384')],
    ["noninteger created", (p: string) => p.replace(`created=${now}`, `created="${now}"`)],
    ["nonstring nonce", (p: string) => p.replace('nonce="nonce"', 'nonce=1')],
    ["duplicate parameter", (p: string) => p + ';tag="mitomein-v1"'],
  ])("rejects a valid signature with %s", async (_name, change) => {
    const { db, dependencies } = setup();
    const request = await signed();
    const raw = request.headers.get("signature-input")!;
    const params = change(raw.slice(raw.indexOf(';')));
    expect((await verifySignedRequest(await signed({ params }), dependencies, now)).ok).toBe(false);
    expect(nonceCount(db)).toBe(0);
  });

  it.each([["@method"], ["@target-uri"], ["@method", "@target-uri"]])("rejects missing coverage %j", async (...components) => {
    const { db, dependencies } = setup();
    const request = await signed({ method: "POST", body: "{}", components });
    expect((await verifySignedRequest(request, dependencies, now)).ok).toBe(false);
    expect(nonceCount(db)).toBe(0);
  });

  it.each([
    { created: now - 66, expires: now - 6 },
    { created: now + 6, expires: now + 60 },
    { created: now, expires: now + 61 },
    { created: now, expires: now },
  ])("rejects out-of-profile times %j", async options => {
    const { db, dependencies } = setup();
    expect((await verifySignedRequest(await signed(options), dependencies, now)).ok).toBe(false);
    expect(nonceCount(db)).toBe(0);
  });

  it.each(["workload_sessions", "human_sessions"])("rejects revoked and expired %s", async table => {
    for (const assignment of ["revoked_at = 1", `expires_at = ${now}`]) {
      const { db, dependencies } = setup();
      db.exec(`UPDATE ${table} SET ${assignment}`);
      expect((await verifySignedRequest(await signed(), dependencies, now)).ok).toBe(false);
      expect(nonceCount(db)).toBe(0);
    }
  });

  it("rejects a Console parent session, mismatched stored key, and stored algorithm", async () => {
    for (const [jwk, kind, algorithm] of [
      [publicJwk, "console", "ml-dsa-65"], [publicJwk, "cli", "ecdsa-p384-sha384"],
      [fixtures.publicJwk, "cli", "ml-dsa-65"],
    ] as const) {
      const { db, dependencies } = setup(jwk, keyId, kind, algorithm);
      expect((await verifySignedRequest(await signed(), dependencies, now)).ok).toBe(false);
      expect(nonceCount(db)).toBe(0);
    }
  });

  it("rejects session ID alone and another session's keyid", async () => {
    const { db, dependencies } = setup();
    expect((await verifySignedRequest(new Request("https://broker.example/v1/session", { headers: { Authorization: "Bearer ws" } }), dependencies, now)).ok).toBe(false);
    db.prepare("INSERT INTO workload_sessions VALUES ('ws2', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)").run(JSON.stringify(fixtures.publicJwk), fixtures.keyId, now + 1000);
    const request = await signed();
    request.headers.set("signature-input", request.headers.get("signature-input")!.replace(keyId, fixtures.keyId));
    expect((await verifySignedRequest(request, dependencies, now)).ok).toBe(false);
    expect(nonceCount(db)).toBe(0);
  });

  it("does not consume the nonce of an invalid signature, then accepts the valid original once", async () => {
    const { db, dependencies } = setup();
    const request = await signed();
    const altered = new Request(request);
    altered.headers.set("signature", `sig1=:${Buffer.alloc(3309).toString("base64")}:`);
    expect((await verifySignedRequest(altered, dependencies, now)).ok).toBe(false);
    expect(nonceCount(db)).toBe(0);
    expect((await verifySignedRequest(new Request(request), dependencies, now)).ok).toBe(true);
    expect(await verifySignedRequest(request, dependencies, now)).toEqual({ ok: false, status: 409 });
    expect(db.prepare("SELECT retain_until FROM used_nonces").get()!['retain_until']).toBe(now + 65);
  });

  it("accepts exactly one of concurrent identical signatures", async () => {
    const { db, dependencies } = setup();
    const request = await signed();
    const results = await Promise.all(Array.from({ length: 8 }, () => verifySignedRequest(new Request(request), dependencies, now)));
    expect(results.filter(result => result.ok)).toHaveLength(1);
    expect(results.filter(result => !result.ok && result.status === 409)).toHaveLength(7);
    expect(nonceCount(db)).toBe(1);
  });

  it("keeps the same nonce independent across two authenticated sessions", async () => {
    const { db, dependencies } = setup();
    db.prepare("INSERT INTO workload_sessions VALUES ('ws2', 'cli', ?, ?, 'ml-dsa-65', ?, NULL)")
      .run(JSON.stringify(fixtures.publicJwk), fixtures.keyId, now + 1000);
    const fixture = fixtures.cases.find(item => item.name === "get")!;
    expect((await verifySignedRequest(await signed({ nonce: fixture.nonce }), dependencies, now)).ok).toBe(true);
    expect((await verifySignedRequest(rustRequest(fixture), dependencies, now)).ok).toBe(true);
    expect(nonceCount(db)).toBe(2);
  });

  it("accepts the configured skew boundaries but not a signature whose retention has ended", async () => {
    const { dependencies } = setup();
    expect((await verifySignedRequest(await signed({ created: now + 5, expires: now + 60, nonce: "future-boundary" }), dependencies, now)).ok).toBe(true);
    expect((await verifySignedRequest(await signed({ created: now - 60, expires: now - 4, nonce: "past-boundary" }), dependencies, now)).ok).toBe(true);
    expect((await verifySignedRequest(await signed({ created: now - 60, expires: now - 5 }), dependencies, now)).ok).toBe(false);
  });

  it("rejects malformed or ambiguous signature fields without consuming a nonce", async () => {
    for (const [header, value] of [
      ["signature-input", "sig1=("], ["signature", "sig1=:!not-base64!:"],
      ["signature", "sig1=:AA==:, sig1=:AA==:"],
    ]) {
      const { db, dependencies } = setup();
      const request = await signed();
      request.headers.set(header!, value!);
      expect(await verifySignedRequest(request, dependencies, now)).toEqual({ ok: false, status: 401 });
      expect(nonceCount(db)).toBe(0);
    }
  });

  it("rejects a different origin even with a valid signature and misleading Host", async () => {
    const { db, dependencies } = setup();
    const request = await signed({ url: "https://other.example/v1/session" });
    request.headers.set("host", "broker.example");
    expect((await verifySignedRequest(request, dependencies, now)).ok).toBe(false);
    expect(nonceCount(db)).toBe(0);
  });

  it("requires POST body and a covered SHA-256 digest, including an empty body", async () => {
    const { dependencies } = setup();
    expect((await verifySignedRequest(await signed({ method: "POST" }), dependencies, now)).ok).toBe(false);
    expect((await verifySignedRequest(await signed({ method: "POST", body: "", digest: "sha-512=:AA==:" }), dependencies, now)).ok).toBe(false);
    expect((await verifySignedRequest(await signed({ method: "POST", body: "" }), dependencies, now)).ok).toBe(true);
  });

  it.each([undefined, {}, { ...config, clockSkewSeconds: undefined }, { ...config, maxValiditySeconds: undefined },
    { ...config, publicOrigin: "https://broker.example/" }, { ...config, maxValiditySeconds: 0 },
    { ...config, clockSkewSeconds: -1 }])("fails closed without complete H5 and origin configuration %j", async signature => {
    const { db, dependencies } = setup();
    const broker = createBroker({ ...dependencies, signature, now: () => now,
      signedRoutes: [{ method: "POST", matches: path => path === "/v1/test", handle: () => new Response("unreachable") }] });
    expect((await broker.fetch(await signed())).status).toBe(503);
    expect((await broker.fetch(await signed({ method: "POST", url: "https://broker.example/v1/test", body: "{}" }))).status).toBe(503);
    expect(nonceCount(db)).toBe(0);
  });

  it("fails closed on missing storage and read/write failures", async () => {
    expect(await verifySignedRequest(await signed(), { signature: config }, now)).toEqual({ ok: false, status: 503 });
    for (const operation of ["SELECT", "INSERT"]) {
      const { db, dependencies } = setup();
      const original = dependencies.database.prepare.bind(dependencies.database);
      dependencies.database.prepare = sql => { if (sql.startsWith(operation)) throw new Error("unavailable"); return original(sql); };
      expect(await verifySignedRequest(await signed(), dependencies, now)).toEqual({ ok: false, status: 503 });
      expect(nonceCount(db)).toBe(0);
    }
  });
});
