import { ApiError } from "../requests/api.js";

/** Only the second consents to issuing tokens. Permits of the first never allow it. */
const confirmations = ["explicit-direct-read-permit-v1", "explicit-direct-iat-issuance-v2"] as const;
const states = ["active", "withdrawn", "expired", "invalidated"] as const;
export interface PermitTarget {
  readonly permitId: string; readonly host: string; readonly guest: string;
  readonly organizationId: number; readonly installationId: number; readonly repositoryId: number;
  readonly bindingId: string; readonly githubUserId: number; readonly validUntil: number; readonly maxTtl: number;
}
export interface Permit extends Omit<PermitTarget, "permitId"> {
  readonly id: string; readonly validFrom: number; readonly revokedAt: number | null; readonly state: typeof states[number];
  readonly confirmation: typeof confirmations[number];
  /** Issuance attempts, whatever their result. Null if the permit allows none. */
  readonly maxIssuances: 1 | null;
}
/** `maxActive` counts active permits of every guest in the instance. */
export interface PermitLimits { readonly maxDurationSeconds: number; readonly maxTtl: number; readonly maxActive: number }
/** `now` is the Broker's clock. Null `limits` means nothing can be confirmed, while listing and withdrawal still work. */
export interface PermitList { readonly now: number; readonly limits: PermitLimits | null; readonly permits: readonly Permit[] }
export interface PermitsApi {
  read(): Promise<PermitList>;
  /** Uses a temporary GitHub token on the Broker, so call it only on an explicit request. */
  resolve(selection: RepositorySelection): Promise<ConfirmedRepository>;
  /** Consents to issuing tokens to the guest, not only to recording a permit. */
  confirm(target: PermitTarget): Promise<void>;
  withdraw(permitId: string): Promise<void>;
}
export type RepositorySelection = Pick<PermitTarget, "organizationId" | "installationId" | "repositoryId">;
export interface ConfirmedRepository extends RepositorySelection {
  readonly organizationLogin: string; readonly repositoryName: string; readonly private: boolean; readonly bindingId: string; readonly githubUserId: number;
}

const object = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const time = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= 8640000000000;
export const positive = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;
/** Bounds both the permit period and the requestable maximum, in seconds. */
export const validPeriod = (v: unknown, max = 3600): v is number => positive(v) && v <= max;
const text = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length <= 128;
const permitId = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);

export function newPermitId(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function parsePermit(v: unknown): Permit {
  const state = object(v) ? states.find(name => name === v.state) : undefined;
  const confirmation = object(v) ? confirmations.find(name => name === v.confirmation) : undefined;
  const maxIssuances = confirmation === "explicit-direct-iat-issuance-v2" ? 1 : null;
  if (!object(v) || !state || !confirmation || v.maxIssuances !== maxIssuances || !permitId(v.id) || !text(v.host) || !text(v.guest) || !text(v.bindingId)
    || !positive(v.organizationId) || !positive(v.installationId) || !positive(v.repositoryId) || !positive(v.githubUserId)
    || !time(v.validFrom) || !time(v.validUntil) || v.validUntil <= v.validFrom || !validPeriod(v.maxTtl)
    || !(v.revokedAt === null || time(v.revokedAt))
    || state === "withdrawn" && v.revokedAt === null || state === "active" && v.revokedAt !== null) throw Error("Invalid permit");
  return { id: v.id, host: v.host, guest: v.guest, organizationId: v.organizationId, installationId: v.installationId,
    repositoryId: v.repositoryId, bindingId: v.bindingId, githubUserId: v.githubUserId, validFrom: v.validFrom,
    validUntil: v.validUntil, maxTtl: v.maxTtl, revokedAt: v.revokedAt, state, confirmation, maxIssuances };
}
function parseLimits(v: unknown): PermitLimits | null {
  if (v === null) return null;
  if (!object(v) || !validPeriod(v.maxDurationSeconds) || !validPeriod(v.maxTtl) || !positive(v.maxActive)) throw Error("Invalid permit limits");
  return { maxDurationSeconds: v.maxDurationSeconds, maxTtl: v.maxTtl, maxActive: v.maxActive };
}
export function createPermitsApi(transport: typeof fetch = fetch): PermitsApi {
  async function request(path: string, body?: unknown, status = body === undefined ? 200 : 201) {
    const response = await transport(`/v1/console/hyperv/permits${path}`, { method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { Accept: "application/json", ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== status || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid permit response");
    const value: unknown = await response.json();
    if (!object(value)) throw Error("Invalid permit response");
    return value;
  }
  return {
    async read() {
      const value = await request("");
      if (!time(value.now) || !Array.isArray(value.permits)) throw Error("Invalid permits");
      const permits = value.permits.map(parsePermit);
      if (new Set(permits.map(p => p.id)).size !== permits.length) throw Error("Duplicate permit");
      return { now: value.now, limits: parseLimits(value.limits), permits };
    },
    async resolve({ organizationId, installationId, repositoryId }) {
      const v = await request("/targets", { organizationId, installationId, repositoryId }, 200);
      if (v.organizationId !== organizationId || v.installationId !== installationId || v.repositoryId !== repositoryId
        || !text(v.organizationLogin) || !text(v.repositoryName) || typeof v.private !== "boolean" || !text(v.bindingId) || !positive(v.githubUserId)) throw Error("Invalid target");
      return { organizationId, installationId, repositoryId, organizationLogin: v.organizationLogin, repositoryName: v.repositoryName, private: v.private,
        bindingId: v.bindingId, githubUserId: v.githubUserId };
    },
    async confirm(target) {
      const value = await request("", { confirmation: "explicit-direct-iat-issuance-v2", maxIssuances: 1, ...target });
      if (value.id !== target.permitId || value.validUntil !== target.validUntil || !time(value.validFrom) || value.validFrom >= target.validUntil) throw Error("Invalid confirmation");
    },
    async withdraw(id) {
      const value = await request("/withdrawals", { confirmation: "explicit-direct-permit-withdrawal-v1", permitId: id }, 200);
      if (value.id !== id || value.revoked !== true || value.tokenRevocation !== "unconfirmed") throw Error("Invalid withdrawal");
    },
  };
}
