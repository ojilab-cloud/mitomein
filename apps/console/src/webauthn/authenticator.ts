import type { CredentialJSON } from "./api.js";

export function supported(): boolean {
  return typeof PublicKeyCredential === "function" && typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function"
    && typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function"
    && typeof PublicKeyCredential.prototype.toJSON === "function";
}
function serialize(credential: Credential | null): CredentialJSON {
  if (!(credential instanceof PublicKeyCredential)) throw Error("No public key credential");
  return credential.toJSON();
}
export async function createCredential(options: PublicKeyCredentialCreationOptionsJSON, signal: AbortSignal): Promise<CredentialJSON> {
  return serialize(await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options), signal }));
}
export async function getCredential(options: PublicKeyCredentialRequestOptionsJSON, signal: AbortSignal): Promise<CredentialJSON> {
  return serialize(await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options), signal }));
}
