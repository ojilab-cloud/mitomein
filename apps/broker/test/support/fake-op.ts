import { signJwt, type JwsSigningKey } from "@mitomein/jws";
import { s256CodeChallenge } from "@mitomein/pkce";

export async function createOpKey(kid: string) {
  const pair = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const signingKey: JwsSigningKey = { kid, alg: "RS256", privateKey: pair.privateKey };
  const publicJwk = { ...await crypto.subtle.exportKey("jwk", pair.publicKey), kid,
    alg: signingKey.alg, use: "sig" } as JsonWebKey;
  return { signingKey, publicJwk, publicKey: pair.publicKey };
}

export function createFakeOp(config: {
  issuer: string; clientId: string; hostedDomain: string; loginLifetimeSeconds: number;
  syntheticCode?: string;
}, now: number, key: { signingKey: JwsSigningKey; publicJwk: JsonWebKey }, redirectUris: readonly string[] = []) {
  const controls = {
    time: now, nonce: "", failToken: false, invalidJson: false, slow: false,
    claims: {} as Record<string, unknown>, metadata: {} as Record<string, unknown>,
    keys: undefined as unknown,
  };
  const calls: { url: string; init: RequestInit | undefined }[] = [];
  const codes = new Map<string, { nonce: string; redirectUri: string; challenge: string }>();
  let issuedToken = "";
  const fetcher = async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    if (url === `${config.issuer}/.well-known/openid-configuration`) {
      return Response.json({ issuer: config.issuer, authorization_endpoint: `${config.issuer}/authorize`,
        token_endpoint: `${config.issuer}/token`, jwks_uri: `${config.issuer}/jwks`,
        response_types_supported: ["code"], subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"], code_challenge_methods_supported: ["S256"],
        ...controls.metadata });
    }
    if (url === `${config.issuer}/jwks`) return Response.json({ keys: controls.keys ?? [key.publicJwk] });
    const authorization = new URL(url);
    if (authorization.origin + authorization.pathname === `${config.issuer}/authorize`) {
      const p = authorization.searchParams;
      const redirectUri = p.get("redirect_uri") ?? "";
      if (!redirectUris.includes(redirectUri) || p.get("client_id") !== config.clientId ||
        p.get("response_type") !== "code" || p.get("code_challenge_method") !== "S256" ||
        !p.get("state") || !p.get("nonce") || !p.get("code_challenge")) {
        return new Response(null, { status: 400 });
      }
      const code = crypto.randomUUID();
      codes.set(code, { nonce: p.get("nonce")!, redirectUri, challenge: p.get("code_challenge")! });
      const callback = new URL(redirectUri);
      callback.searchParams.set("state", p.get("state")!);
      callback.searchParams.set("code", code);
      return new Response(null, { status: 302, headers: { Location: callback.href } });
    }
    if (url === `${config.issuer}/token`) {
      if (controls.failToken) return new Response("synthetic-code synthetic-client-secret", { status: 500 });
      if (controls.invalidJson) return new Response("synthetic-code not-json");
      let nonce = controls.nonce;
      const p = new URLSearchParams(init?.body as string);
      // Handler-only tests explicitly configure their synthetic code. Full flows
      // require a one-use code and a callback from the trusted configuration.
      if (redirectUris.length) {
        const code = p.get("code") ?? "";
        const pending = codes.get(code);
        if (!pending || p.get("redirect_uri") !== pending.redirectUri ||
          p.get("client_id") !== config.clientId ||
          await s256CodeChallenge(p.get("code_verifier") ?? "") !== pending.challenge) {
          return new Response(null, { status: 400 });
        }
        codes.delete(code);
        nonce = pending.nonce;
      } else if (!config.syntheticCode || p.get("code") !== config.syntheticCode) {
        return new Response(null, { status: 400 });
      }
      if (controls.slow) controls.time += config.loginLifetimeSeconds;
      issuedToken = await signJwt(key.signingKey, "JWT", {
        iss: config.issuer, sub: "stable-subject", aud: config.clientId, hd: config.hostedDomain,
        nonce, iat: now - 1, exp: now + 300, ...controls.claims,
      });
      return Response.json({ id_token: issuedToken, access_token: "ignored-access-token", refresh_token: "ignored-refresh-token" });
    }
    throw new Error("Unexpected fake OP URL");
  };
  return { controls, calls, fetch: fetcher, token: () => issuedToken };
}
