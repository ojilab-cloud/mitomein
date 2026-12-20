import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { expect, it } from "vitest";
import { applyD1Migrations, schemaQuery } from "./support/migrations.js";
import { migratedSqlite } from "./support/sqlite.js";
import { startWorkerd } from "./support/workerd.js";

// Test-only bindings and explicit time/limits: nothing is added to the deployed Worker.
it("verifies Rust signatures at the Broker boundary in local workerd with real D1 nonce concurrency", async () => {
  const runtime = await startWorkerd(new URL("./signature-worker.ts", import.meta.url), {
    env: { DB: { type: "d1", id: "signature-test" } },
  });
  try {
    const database = await runtime.getD1Database("DB");
    await applyD1Migrations(database);
    const sqlite = migratedSqlite();
    try {
      const actual = (await database.prepare(schemaQuery).all()).results;
      expect(actual.length).toBeGreaterThan(0);
      expect(actual).toEqual(sqlite.prepare(schemaQuery).all().map(row => ({ ...row })));
    } finally {
      sqlite.close();
    }
    const fixtures = JSON.parse(readFileSync(new URL("../../../fixtures/httpsig/requests.json", import.meta.url), "utf8")) as {
      publicJwk: JsonWebKey; keyId: string;
      cases: { name: string; method: string; targetUri: string; signatureInput: string; signature: string;
        contentDigest: string | null; body: string | null; valid: boolean }[];
    };
    await database.prepare("INSERT INTO humans VALUES ('human', 'issuer', 'subject')").run();
    await database.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, revoked_at) VALUES ('cli', 'human', 'cli', 1800001000, NULL)").run();
    await database.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', 1800001000, NULL)")
      .bind(JSON.stringify(fixtures.publicJwk), fixtures.keyId).run();
    const dispatch = (fixture: typeof fixtures.cases[number]) => runtime.dispatchFetch(fixture.targetUri, {
      method: fixture.method,
      headers: { "signature-input": fixture.signatureInput, signature: fixture.signature,
        ...(fixture.contentDigest !== null ? { "content-digest": fixture.contentDigest } : {}) },
      ...(fixture.body !== null ? { body: fixture.body } : {}),
    });
    for (const fixture of fixtures.cases) {
      await database.prepare("DELETE FROM used_nonces").run();
      expect((await dispatch(fixture)).status, fixture.name).toBe(fixture.valid ? 200 : 401);
    }
    const fixture = fixtures.cases.find(item => item.name === "get")!;
    const address = await runtime.ready;
    const target = new URL(fixture.targetUri);
    // Use the HTTP socket, not dispatchFetch: undici removes Content-Length: 0
    // from GETs, hiding workerd's distinction between absent and empty bodies.
    const rawGet = (withEmptyBody: boolean) => new Promise<string>((resolve, reject) => {
      const socket = connect(Number(address.port), address.hostname, () => {
        socket.end([
          `GET ${target.pathname}${target.search} HTTP/1.1`,
          `Host: ${target.host}`,
          `MF-Original-URL: ${fixture.targetUri}`,
          `Signature-Input: ${fixture.signatureInput}`,
          `Signature: ${fixture.signature}`,
          ...(withEmptyBody ? ["Content-Length: 0"] : []),
          "Connection: close", "", "",
        ].join("\r\n"));
      });
      let response = "";
      socket.setEncoding("utf8");
      socket.setTimeout(5000, () => socket.destroy(new Error("Raw GET timed out")));
      socket.on("data", chunk => { response += chunk; });
      socket.on("error", reject);
      socket.on("end", () => resolve(response.split("\r\n")[0]!));
    });
    await database.prepare("DELETE FROM used_nonces").run();
    expect(await rawGet(true)).toBe("HTTP/1.1 401 Unauthorized");
    expect((await database.prepare("SELECT count(*) AS n FROM used_nonces").first<{ n: number }>())!.n).toBe(0);
    // Reusing the unchanged fixture proves the rejected framing did not consume
    // its nonce, and that the signature is valid when the body stays absent.
    expect(await rawGet(false)).toBe("HTTP/1.1 200 OK");
    expect((await database.prepare("SELECT count(*) AS n FROM used_nonces").first<{ n: number }>())!.n).toBe(1);
    await database.prepare("DELETE FROM used_nonces").run();
    // An invalid signature using the original nonce must not preempt the genuine request.
    const invalid = { ...fixture, signature: `sig1=:${Buffer.alloc(3309).toString("base64")}:` };
    expect((await dispatch(invalid)).status).toBe(401);
    const responses = await Promise.all(Array.from({ length: 8 }, () => dispatch(fixture)));
    expect(responses.filter(response => response.status === 200)).toHaveLength(1);
    expect(responses.filter(response => response.status === 409)).toHaveLength(7);
    expect((await database.prepare("SELECT count(*) AS n FROM used_nonces").first<{ n: number }>())!.n).toBe(1);
    await database.prepare("UPDATE human_sessions SET revoked_at = 1800000000").run();
    expect((await dispatch(fixture)).status).toBe(401);
  } finally {
    await runtime.dispose();
  }
}, 30000);
