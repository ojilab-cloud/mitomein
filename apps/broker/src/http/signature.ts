import { verifyDigest } from "@mitomein/digest-fields";
import { selectSignature, verifyMlDsa65Request, type SelectedSignature } from "@mitomein/http-message-signatures";
import { jwkThumbprint } from "@mitomein/jwk-thumbprint";
import { parseDictionary } from "@mitomein/structured-fields";
import { signatureConfig } from "../config/signature.js";
import { BrokerStore, type StoreDatabase } from "../store/index.js";
import { findSigningSession } from "../store/sessions.js";

export interface VerifiedCaller {
  workloadSessionId: string;
  humanSessionId: string;
  humanId: string;
  keyThumbprint: string;
  sessionExpiresAt: number;
  nonce: string;
}
export type Verification = { ok: true; caller: VerifiedCaller } | { ok: false; status: 401 | 409 | 503 };
const denied = { ok: false, status: 401 } as const;

type DenialStage =
  | "profile-origin" | "profile-signature-input-missing" | "profile-signature-missing"
  | "profile-labels" | "profile-selection" | "profile-parameter-count" | "profile-parameters"
  | "profile-time" | "profile-components" | "profile-body" | "profile-digest-coverage" | "profile-fields"
  | "key-profile" | "key-digest" | "key-signature" | "key-fields"
  | "session-lookup" | "session-fields";

/** Temporary live diagnostics: fixed stages only, never request, session, key, or error values. */
function deny(stage: DenialStage): typeof denied {
  try { console.warn(`signed-request-denied:${stage}`); }
  catch { /* Diagnostics must not change authentication or the client response. */ }
  return denied;
}

/** Reject Structured Fields recovery (including duplicate parameters), rather than picking a winner. */
function dictionary(value: string) {
  return parseDictionary(value, { onRecovery() { throw new Error("Ambiguous signature field"); } });
}

export interface SignatureProfile {
  signature: SelectedSignature;
  keyId: string;
  nonce: string;
  retainUntil: number;
}
type Failure = { ok: false; status: 401 | 503 };

/** Checks the request profile without resolving a session or consuming a nonce. */
export function verifyProfile(
  request: Request,
  configuration: unknown,
  now: number,
): { ok: true; selected: SignatureProfile } | Failure {
  const config = signatureConfig(configuration);
  if (!config || !Number.isSafeInteger(now) || now < 0) return { ok: false, status: 503 };
  try {
    const url = new URL(request.url);
    if (url.origin !== config.publicOrigin || url.username || url.password || url.hash) return deny("profile-origin");
    const inputs = dictionary(request.headers.get("signature-input") ?? "");
    const signatures = dictionary(request.headers.get("signature") ?? "");
    // One profile and one signature: no alternate-label or alternate-algorithm fallback.
    if (inputs.length !== 1 || signatures.length !== 1 || inputs[0]?.[0] !== "sig1" || signatures[0]?.[0] !== "sig1") {
      return deny(!request.headers.has("signature-input") ? "profile-signature-input-missing"
        : !request.headers.has("signature") ? "profile-signature-missing" : "profile-labels");
    }
    const selected = selectSignature(inputs, signatures, "sig1");
    if (!selected) return deny("profile-selection");
    const params = selected.input.params;
    if (params.length !== 6) return deny("profile-parameter-count");
    const param = (name: string) => params.find(([key]) => key === name)?.[1];
    const created = param("created"), expires = param("expires");
    const nonce = param("nonce"), keyId = param("keyid");
    const alg = param("alg"), tag = param("tag");
    if (created?.type !== "integer" || expires?.type !== "integer"
      || nonce?.type !== "string" || !nonce.value || keyId?.type !== "string" || !keyId.value
      || alg?.type !== "string" || alg.value !== "ml-dsa-65" || tag?.type !== "string" || tag.value !== "mitomein-v1") return deny("profile-parameters");
    const retainUntil = expires.value + config.clockSkewSeconds;
    if (!Number.isSafeInteger(retainUntil) || created.value < 0 || expires.value <= created.value
      || expires.value - created.value > config.maxValiditySeconds
      || created.value > now + config.clockSkewSeconds || retainUntil <= now) return deny("profile-time");
    const components = selected.input.items.map(item => item.value.type === "string" && item.params.length === 0 ? item.value.value : "");
    if (!components.includes("@method") || !components.includes("@target-uri")) return deny("profile-components");
    const hasBody = request.body !== null;
    if (request.method === "POST" && !hasBody) return deny("profile-body");
    if ((hasBody || request.headers.has("content-digest")) && !components.includes("content-digest")) return deny("profile-digest-coverage");
    return { ok: true, selected: { signature: selected, keyId: keyId.value, nonce: nonce.value, retainUntil } };
  } catch {
    return deny("profile-fields");
  }
}

/** Proves possession of the supplied public key, not session validity or replay safety.
 * Pass the selection from verifyProfile for this request. Body reads leave it intact.
 */
export async function verifyWithKey(
  request: Request,
  selected: SignatureProfile,
  jwk: unknown,
): Promise<{ ok: true } | Failure> {
  try {
    if (typeof jwk !== "object" || jwk === null || !("kty" in jwk) || jwk.kty !== "AKP"
      || !("alg" in jwk) || jwk.alg !== "ML-DSA-65" || "priv" in jwk
      || await jwkThumbprint(jwk) !== selected.keyId) return deny("key-profile");
    if (request.body !== null || request.headers.has("content-digest")) {
      const digest = dictionary(request.headers.get("content-digest") ?? "");
      const member = digest[0]?.[1];
      if (digest.length !== 1 || digest[0]?.[0] !== "sha-256" || member?.kind !== "item"
        || member.value.type !== "bytes" || member.params.length !== 0
        || !await verifyDigest("sha-256", member.value.value, new Uint8Array(await request.clone().arrayBuffer()))) return deny("key-digest");
    }
    const key = await crypto.subtle.importKey("jwk", jwk as JsonWebKey, "ML-DSA-65", false, ["verify"]).catch(() => undefined);
    if (!key) return { ok: false, status: 503 };
    if (!await verifyMlDsa65Request(key, request, selected.signature)) return deny("key-signature");
    return { ok: true };
  } catch {
    return deny("key-fields");
  }
}

/** The only authentication boundary that constructs VerifiedCaller. */
export async function verifySignedRequest(
  request: Request,
  dependencies: { database?: StoreDatabase; signature?: unknown },
  now: number,
): Promise<Verification> {
  if (!dependencies.database) return { ok: false, status: 503 };
  const profile = verifyProfile(request, dependencies.signature, now);
  if (!profile.ok) return profile;
  const db = dependencies.database;
  const { selected } = profile;
  try {
    let session;
    try { session = await findSigningSession(db, selected.keyId, now); }
    catch { return { ok: false, status: 503 }; }
    if (!session || session.signatureAlgorithm !== "ml-dsa-65") return deny("session-lookup");
    const verified = await verifyWithKey(request, selected, JSON.parse(session.publicKey));
    if (!verified.ok) return verified;
    try {
      if (!await new BrokerStore(db).consumeNonce(session.workloadSessionId, selected.nonce, selected.retainUntil, now)) return { ok: false, status: 409 };
    } catch { return { ok: false, status: 503 }; }
    return { ok: true, caller: {
      workloadSessionId: session.workloadSessionId, humanSessionId: session.humanSessionId,
      humanId: session.humanId, keyThumbprint: session.keyThumbprint,
      sessionExpiresAt: session.sessionExpiresAt, nonce: selected.nonce,
    } };
  } catch {
    // Malformed client fields never authenticate and do not consume a nonce.
    return deny("session-fields");
  }
}
