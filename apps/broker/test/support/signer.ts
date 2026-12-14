import { jwkThumbprint } from "@mitomein/jwk-thumbprint";
import { parseDictionary } from "@mitomein/structured-fields";
import { signatureBase } from "@mitomein/http-message-signatures";

export interface SigningOptions {
  method?: string; url?: string; body?: string; components?: string[]; params?: string;
  nonce?: string; created?: number; expires?: number; digest?: string;
}

export async function createSigner() {
  const keys = await crypto.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]) as CryptoKeyPair;
  const publicJwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
  const keyId = await jwkThumbprint(publicJwk);
  return { keys, publicJwk, keyId,
    sign: (now: number, options: SigningOptions = {}) => signRequest(keys.privateKey, keyId, now, options) };
}

export async function signRequest(privateKey: CryptoKey, keyId: string, now: number, options: SigningOptions = {}) {
  const method = options.method ?? "GET", url = options.url ?? "https://broker.example/v1/session";
  const headers = new Headers();
  if (options.body !== undefined) {
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(options.body));
    headers.set("content-digest", options.digest ?? `sha-256=:${Buffer.from(hash).toString("base64")}:`);
  }
  const components = options.components ?? ["@method", "@target-uri", ...(options.body !== undefined ? ["content-digest"] : [])];
  const params = options.params ?? `;created=${options.created ?? now};expires=${options.expires ?? now + 60};nonce="${options.nonce ?? 'nonce'}";keyid="${keyId}";alg="ml-dsa-65";tag="mitomein-v1"`;
  const input = `sig1=(${components.map(c => `"${c}"`).join(" ")})${params}`;
  const selected = parseDictionary(input)[0]![1];
  if (selected.kind !== "inner-list") throw new Error("Invalid test input");
  const base = signatureBase({ method, url, headers }, components, selected)!;
  const signature = await crypto.subtle.sign("ML-DSA-65", privateKey, new TextEncoder().encode(base));
  headers.set("signature-input", input);
  headers.set("signature", `sig1=:${Buffer.from(signature).toString("base64")}:`);
  return new Request(url, { method, headers, ...(options.body !== undefined ? { body: options.body } : {}) });
}
