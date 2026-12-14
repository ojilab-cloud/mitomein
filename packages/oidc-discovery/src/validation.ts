import type { ProviderMetadata } from "./oidc-discovery.js";

/** Metadata or an issuer identifier that cannot be used for Discovery. */
export class InvalidProviderMetadataError extends Error {
  override readonly name = "InvalidProviderMetadataError";
}

/** Discovery 1.0 §3: issuer identifiers are HTTPS URLs without query or fragment. */
export function validateIssuer(issuer: string): void {
  validateHttpsUrl(issuer);
  const url = new URL(issuer);
  if (issuer.includes("?") || issuer.includes("#") || url.username !== "" || url.password !== "") {
    throw new InvalidProviderMetadataError("issuer must not contain query, fragment, or credentials");
  }
}

const REQUIRED_STRINGS = ["issuer", "authorization_endpoint", "jwks_uri"] as const;
const REQUIRED_ARRAYS = ["response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported"] as const;
const OPTIONAL_URLS = [
  "token_endpoint", "userinfo_endpoint", "registration_endpoint", "end_session_endpoint",
] as const;
const OPTIONAL_ARRAYS = [
  "scopes_supported", "response_modes_supported", "grant_types_supported", "acr_values_supported",
  "id_token_encryption_alg_values_supported", "id_token_encryption_enc_values_supported", "userinfo_signing_alg_values_supported",
  "userinfo_encryption_alg_values_supported", "userinfo_encryption_enc_values_supported", "request_object_signing_alg_values_supported",
  "request_object_encryption_alg_values_supported", "request_object_encryption_enc_values_supported", "token_endpoint_auth_methods_supported",
  "token_endpoint_auth_signing_alg_values_supported", "display_values_supported", "claim_types_supported", "claims_supported",
  "claims_locales_supported", "ui_locales_supported", "code_challenge_methods_supported",
] as const;
const OPTIONAL_BOOLEANS = [
  "claims_parameter_supported", "request_parameter_supported", "request_uri_parameter_supported",
  "require_request_uri_registration", "authorization_response_iss_parameter_supported",
] as const;

/**
 * Validates a parsed Discovery document, including exact issuer equality (Discovery 1.0 §4.3).
 * Unknown extension members are retained. No network requests, caching, endpoint trust decisions,
 * or token-claim validation are performed. A code-flow caller must additionally require token_endpoint.
 */
export function parseProviderMetadata(document: unknown, expectedIssuer: string): ProviderMetadata {
  validateIssuer(expectedIssuer);
  if (typeof document !== "object" || document === null || Array.isArray(document)) {
    throw new InvalidProviderMetadataError("metadata must be a JSON object");
  }
  const metadata = document as Record<string, unknown>;
  for (const name of REQUIRED_STRINGS) {
    if (typeof metadata[name] !== "string") throw new InvalidProviderMetadataError(`${name} must be a string`);
    validateHttpsUrl(metadata[name]);
  }
  if (metadata["issuer"] !== expectedIssuer) {
    throw new InvalidProviderMetadataError("issuer does not match");
  }
  for (const name of REQUIRED_ARRAYS) validateStringArray(metadata[name], name);
  for (const name of OPTIONAL_URLS) {
    if (Object.hasOwn(metadata, name)) validateHttpsUrl(metadata[name]);
  }
  for (const name of ["service_documentation", "op_policy_uri", "op_tos_uri"] as const) {
    if (Object.hasOwn(metadata, name) && typeof metadata[name] !== "string") {
      throw new InvalidProviderMetadataError(`${name} must be a string`);
    }
  }
  for (const name of OPTIONAL_ARRAYS) {
    if (Object.hasOwn(metadata, name)) validateStringArray(metadata[name], name);
  }
  for (const name of OPTIONAL_BOOLEANS) {
    if (Object.hasOwn(metadata, name) && typeof metadata[name] !== "boolean") {
      throw new InvalidProviderMetadataError(`${name} must be a boolean`);
    }
  }
  return metadata as ProviderMetadata;
}

function validateStringArray(value: unknown, name: string): void {
  if (!Array.isArray(value) || !value.every((item: unknown) => typeof item === "string")) {
    throw new InvalidProviderMetadataError(`${name} must be a string array`);
  }
}

function validateHttpsUrl(value: unknown): void {
  if (typeof value !== "string" || value.trim() !== value || !value.startsWith("https://")) {
    throw new InvalidProviderMetadataError("metadata URL must use HTTPS");
  }
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || value.includes("#")) throw new Error();
  } catch {
    throw new InvalidProviderMetadataError("metadata URL is invalid");
  }
}
