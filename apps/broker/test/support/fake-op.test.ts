import { beforeAll, expect, it } from "vitest";
import { s256CodeChallenge } from "@mitomein/pkce";
import { createFakeOp, createOpKey } from "./fake-op.js";

let key: Awaited<ReturnType<typeof createOpKey>>;
beforeAll(async () => { key = await createOpKey("test-op"); });
const config = { issuer: "https://op.test", clientId: "client", hostedDomain: "workspace.test", loginLifetimeSeconds: 60 };
const callback = "https://broker.test/v1/console/callback";
const verifier = "a".repeat(43);

async function authorize(redirectUri = callback) {
  const url = new URL(`${config.issuer}/authorize`);
  url.search = new URLSearchParams({ client_id: config.clientId, redirect_uri: redirectUri,
    response_type: "code", code_challenge_method: "S256", code_challenge: await s256CodeChallenge(verifier),
    nonce: "login-nonce", state: "login-state" }).toString();
  return url.href;
}

it("uses only explicitly trusted callbacks and returns state with a one-use code bound to PKCE", async () => {
  const op = createFakeOp(config, 1000, key, [callback]);
  expect((await op.fetch(await authorize("https://attacker.test/callback"))).status).toBe(400);
  const response = await op.fetch(await authorize());
  expect(response.status).toBe(302);
  const location = new URL(response.headers.get("Location")!);
  expect(location.origin + location.pathname).toBe(callback);
  expect(location.searchParams.get("state")).toBe("login-state");
  const exchange = (codeVerifier: string, redirectUri = callback) => op.fetch(`${config.issuer}/token`, {
    method: "POST", body: new URLSearchParams({ client_id: config.clientId,
      code: location.searchParams.get("code")!, code_verifier: codeVerifier, redirect_uri: redirectUri }).toString(),
  });
  expect((await exchange("b".repeat(43))).status).toBe(400);
  expect((await exchange(verifier, "https://attacker.test/callback")).status).toBe(400);
  const token = await exchange(verifier);
  expect(token.status).toBe(200);
  const body = await token.json() as { id_token: string };
  const payload = JSON.parse(Buffer.from(body.id_token.split(".")[1]!, "base64url").toString());
  expect(payload.nonce).toBe("login-nonce");
  expect((await exchange(verifier)).status).toBe(400);
  await expect(op.fetch("https://outside.test/")).rejects.toThrow("Unexpected fake OP URL");
});

it("never chooses a callback when no trusted callback is configured", async () => {
  const op = createFakeOp(config, 1000, key);
  expect((await op.fetch(await authorize())).status).toBe(400);
  expect((await op.fetch(`${config.issuer}/token`, {
    method: "POST", body: "code=synthetic-code",
  })).status).toBe(400);
});
