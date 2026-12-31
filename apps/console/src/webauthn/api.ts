import { ApiError } from "../requests/api.js";

/** Relayed to the Broker unread; only the Broker verifies it. */
export type CredentialJSON = ReturnType<PublicKeyCredential["toJSON"]>;
export type Registration = { readonly id: string; readonly createdAt: number }
  & ({ readonly fingerprint: string; readonly revokedAt: null } | { readonly fingerprint: null; readonly revokedAt: number });
export interface Attempt { readonly id: string; readonly options: PublicKeyCredentialCreationOptionsJSON; readonly expiresAt: number }
export interface Authorization { readonly authorizeUrl: string; readonly fingerprint: string; readonly expiresAt: number }
export interface Pending { readonly id: string; readonly fingerprint: string; readonly options: PublicKeyCredentialRequestOptionsJSON; readonly expiresAt: number }
export interface WebauthnApi {
  read(): Promise<readonly Registration[]>;
  attempt(): Promise<Attempt>;
  authorize(id: string, credential: CredentialJSON): Promise<Authorization>;
  /** Null when no key awaits the Human's confirmation. */
  pending(): Promise<Pending | null>;
  confirm(id: string, credential: CredentialJSON): Promise<void>;
  remove(id: string): Promise<void>;
}

/** A definite refusal by the Broker. Any other failure leaves the outcome unknown. */
export const refused = (error: unknown): boolean => error instanceof ApiError && [400, 403, 409].includes(error.status);

const object = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const time = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const id = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const digest = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

function parseRegistration(value: unknown): Registration {
  if (!object(value) || !id(value.id) || !time(value.createdAt)) throw Error("Invalid registration");
  const base = { id: value.id, createdAt: value.createdAt };
  if (value.revokedAt === null && digest(value.fingerprint)) return { ...base, fingerprint: value.fingerprint, revokedAt: null };
  if (time(value.revokedAt) && value.revokedAt >= value.createdAt && value.fingerprint === null) return { ...base, fingerprint: null, revokedAt: value.revokedAt };
  throw Error("Invalid registration");
}
function parseAuthorizeUrl(value: unknown): string {
  // The URL carries one-time values, so failures must not include it.
  const url = typeof value === "string" && URL.canParse(value) ? new URL(value) : null;
  if (!url || url.origin !== "https://accounts.google.com" || url.pathname !== "/o/oauth2/v2/auth"
    || url.username || url.password || url.hash) throw Error("Invalid authorization destination");
  return url.href;
}

export function createWebauthnApi(transport: typeof fetch = fetch): WebauthnApi {
  async function request(path: string, status: number, body?: object): Promise<Record<string, unknown>> {
    const response = await transport(`/v1/console/webauthn/registrations${path}`, { method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== status || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid registration response");
    const value: unknown = await response.json();
    if (!object(value)) throw Error("Invalid registration response");
    return value;
  }
  // The browser's parse*OptionsFromJSON validates the members of options before use.
  return {
    async read() {
      const { registrations } = await request("", 200);
      if (!Array.isArray(registrations)) throw Error("Invalid registrations");
      const rows = registrations.map(parseRegistration);
      if (new Set(rows.map(row => row.id)).size !== rows.length) throw Error("Duplicate registration");
      return rows;
    },
    async attempt() {
      const value = await request("/attempts", 201, {});
      if (!id(value.id) || !object(value.options) || !time(value.expiresAt)) throw Error("Invalid attempt");
      return { id: value.id, options: value.options as unknown as PublicKeyCredentialCreationOptionsJSON, expiresAt: value.expiresAt };
    },
    async authorize(attemptId, credential) {
      const value = await request("/authorizations", 200, { id: attemptId, credential });
      const authorizeUrl = parseAuthorizeUrl(value.authorizeUrl);
      if (!digest(value.fingerprint) || !time(value.expiresAt)) throw Error("Invalid authorization");
      return { authorizeUrl, fingerprint: value.fingerprint, expiresAt: value.expiresAt };
    },
    async pending() {
      let value: Record<string, unknown>;
      try { value = await request("/challenges", 200, {}); }
      catch (error) { if (error instanceof ApiError && error.status === 409) return null; throw error; }
      if (!id(value.id) || !digest(value.fingerprint) || !object(value.options) || !time(value.expiresAt)) throw Error("Invalid challenge");
      return { id: value.id, fingerprint: value.fingerprint, options: value.options as unknown as PublicKeyCredentialRequestOptionsJSON, expiresAt: value.expiresAt };
    },
    async confirm(pendingId, credential) {
      const value = await request("", 201, { id: pendingId, confirmed: true, credential });
      if (!id(value.id) || !time(value.createdAt)) throw Error("Invalid registration");
    },
    async remove(registrationId) {
      const value = await request("/removals", 200, { id: registrationId, confirmed: true });
      if (value.id !== registrationId || value.revoked !== true) throw Error("Invalid removal");
    },
  };
}
