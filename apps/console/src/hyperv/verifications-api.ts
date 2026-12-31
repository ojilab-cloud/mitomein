import { ApiError } from "../requests/api.js";
import type { CredentialJSON } from "../webauthn/api.js";

/** A guest request that stopped because the Human has no current UV. */
export interface Verification {
  readonly id: string; readonly host: string; readonly guest: string; readonly vm: string; readonly osUser: string; readonly workload: string;
  readonly organizationId: number; readonly repositoryId: number; readonly createdAt: number; readonly expiresAt: number;
}
/** `now` is the Broker's clock. */
export interface VerificationList { readonly now: number; readonly verifications: readonly Verification[] }
export interface VerificationChallenge { readonly fingerprint: string; readonly options: PublicKeyCredentialRequestOptionsJSON; readonly expiresAt: number }
export interface VerificationsApi {
  read(): Promise<VerificationList>;
  /** Replaces the previous WebAuthn challenge of the request, so call it only on an explicit choice. */
  challenge(id: string): Promise<VerificationChallenge>;
  /** Returns when the recorded UV ends. */
  confirm(id: string, credential: CredentialJSON): Promise<number>;
}

const maxUvSeconds = 86400;
const object = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const time = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= 8640000000000;
const positive = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;
const text = (v: unknown): v is string => typeof v === "string" && /^[!-~]{1,256}$/.test(v);
const opaque = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);
const digest = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);

function parseVerification(v: unknown): Verification {
  if (!object(v) || !opaque(v.id) || !text(v.host) || !text(v.guest) || !text(v.vm) || !text(v.osUser) || !text(v.workload)
    || !positive(v.organizationId) || !positive(v.repositoryId) || !time(v.createdAt) || !time(v.expiresAt) || v.expiresAt <= v.createdAt) throw Error("Invalid verification");
  return { id: v.id, host: v.host, guest: v.guest, vm: v.vm, osUser: v.osUser, workload: v.workload,
    organizationId: v.organizationId, repositoryId: v.repositoryId, createdAt: v.createdAt, expiresAt: v.expiresAt };
}

export function createVerificationsApi(transport: typeof fetch = fetch): VerificationsApi {
  async function request(path: string, body?: object): Promise<Record<string, unknown>> {
    const response = await transport(`/v1/console/hyperv/verifications${path}`, { method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== 200 || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid verification response");
    const value: unknown = await response.json();
    if (!object(value)) throw Error("Invalid verification response");
    return value;
  }
  return {
    async read() {
      const value = await request("");
      if (!time(value.now) || !Array.isArray(value.verifications)) throw Error("Invalid verifications");
      const verifications = value.verifications.map(parseVerification);
      if (new Set(verifications.map(row => row.id)).size !== verifications.length) throw Error("Duplicate verification");
      return { now: value.now, verifications };
    },
    async challenge(id) {
      const value = await request("/challenges", { id });
      // The browser's parseRequestOptionsFromJSON validates the members of options before use.
      if (value.id !== id || !digest(value.fingerprint) || !object(value.options) || !time(value.expiresAt)) throw Error("Invalid challenge");
      return { fingerprint: value.fingerprint, options: value.options as unknown as PublicKeyCredentialRequestOptionsJSON, expiresAt: value.expiresAt };
    },
    async confirm(id, credential) {
      const value = await request("/confirmations", { id, credential });
      if (value.id !== id || !time(value.acceptedAt) || !time(value.validUntil) || value.validUntil <= value.acceptedAt
        || value.validUntil > value.acceptedAt + maxUvSeconds) throw Error("Invalid confirmation");
      return value.validUntil;
    },
  };
}
