import type { SelectedSignature, SignatureRequest } from "./http-message-signatures.js";
import { signatureBase } from "./http-message-signatures.js";

/** FIPS 204 ML-DSA-65 signature size. */
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

/**
 * FIPS 204 pure ML-DSA verification, without prehash. Context defaults to empty.
 * HTTP signatures must use an empty context (C2SP httpsig-pq v1.0.1).
 * The verifier supplies the trusted key; other algorithms and private keys fail closed.
 * Runtime errors (including lack of ML-DSA support) are not verification success.
 */
export async function verifyMlDsa65(
  key: CryptoKey,
  signature: Uint8Array,
  base: string | Uint8Array,
  context: Uint8Array = new Uint8Array(),
): Promise<boolean> {
  if (context.length > 255 || signature.length !== ML_DSA_65_SIGNATURE_BYTES || key.type !== "public" || key.algorithm.name !== "ML-DSA-65") {
    return false;
  }
  try {
    const algorithm = { name: "ML-DSA-65", context: new Uint8Array(context) };
    const message = typeof base === "string" ? new TextEncoder().encode(base) : new Uint8Array(base);
    return await crypto.subtle.verify(algorithm, key, new Uint8Array(signature), message);
  } catch {
    return false;
  }
}

/**
 * Checks the algorithm parameter and reconstructs exactly the selected covered components.
 * Only unparameterized @method, @target-uri, @authority and lowercase HTTP fields are supported.
 * This is not an authentication policy: the caller must check trusted key resolution, required
 * coverage, keyid, tag, time limits, body digest and replay prevention before accepting a request.
 */
export async function verifyMlDsa65Request(
  key: CryptoKey,
  request: SignatureRequest,
  selected: SelectedSignature,
): Promise<boolean> {
  const algorithms = selected.input.params.filter(([name]) => name === "alg");
  if (algorithms.length !== 1 || algorithms[0]?.[1].type !== "string" || algorithms[0][1].value !== "ml-dsa-65") {
    return false;
  }
  const components: string[] = [];
  for (const item of selected.input.items) {
    if (item.value.type !== "string" || item.params.length !== 0) return false;
    const name = item.value.value;
    if (!["@method", "@target-uri", "@authority"].includes(name) && !/^[a-z][a-z0-9!#$%&'*+.^_`|~-]*$/.test(name)) {
      return false;
    }
    if (components.includes(name)) return false;
    components.push(name);
  }
  try {
    const base = signatureBase(request, components, selected.input);
    return base !== undefined && await verifyMlDsa65(key, selected.signature, base);
  } catch {
    return false;
  }
}
