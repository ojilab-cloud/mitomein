import { ApiError } from "../requests/api.js";
export interface Host { readonly id: string; readonly fingerprint: string; readonly createdAt: number; readonly revokedAt: number | null }
export interface Challenge { readonly challenge: string; readonly brokerOrigin: string; readonly issuedAt: number; readonly expiresAt: number }
export interface Packet { readonly payload: string; readonly signature: string }
export interface HostsApi {
  read(): Promise<readonly Host[]>;
  challenge(): Promise<Challenge>;
  register(packet: Packet, fingerprint: string): Promise<void>;
  remove(id: string): Promise<void>;
}
const object = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const time = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const id = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9-]{36}$/.test(value);
export function createHostsApi(transport: typeof fetch = fetch): HostsApi {
  async function request(path: string, body?: unknown, status = body === undefined ? 200 : 201): Promise<Record<string, unknown>> {
    const response = await transport(`/v1/console/hyperv/hosts${path}`, { method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { Accept: "application/json", ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== status || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid host response");
    const value: unknown = await response.json();
    if (!object(value)) throw Error("Invalid host response");
    return value;
  }
  return {
    async read() {
      const value = await request("");
      if (!Array.isArray(value.hosts)) throw Error("Invalid hosts");
      const ids = new Set<string>();
      return value.hosts.map((host: unknown) => {
        if (!object(host) || !id(host.id) || ids.has(host.id) || typeof host.fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(host.fingerprint)
          || !time(host.createdAt) || !(host.revokedAt === null || time(host.revokedAt) && host.revokedAt >= host.createdAt)) throw Error("Invalid host");
        ids.add(host.id);
        return { id: host.id, fingerprint: host.fingerprint, createdAt: host.createdAt, revokedAt: host.revokedAt };
      });
    },
    async challenge() {
      const value = await request("/challenges", {});
      if (typeof value.challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.challenge) || value.brokerOrigin !== location.origin
        || !time(value.issuedAt) || !time(value.expiresAt) || value.expiresAt <= value.issuedAt || value.expiresAt > value.issuedAt + 300) throw Error("Invalid challenge");
      return { challenge: value.challenge, brokerOrigin: value.brokerOrigin, issuedAt: value.issuedAt, expiresAt: value.expiresAt };
    },
    async register(packet, fingerprint) { if (!id((await request("", { ...packet, fingerprint, confirmedPhysicalTpm: true })).id)) throw Error("Invalid registration"); },
    async remove(hostId) { const value = await request("/removals", { id: hostId, confirmed: true }, 200); if (value.id !== hostId || value.revoked !== true) throw Error("Invalid removal"); },
  };
}

function decode(value: unknown, maximum: number): Uint8Array {
  if (typeof value !== "string" || !value || value.length > maximum || !/^[A-Za-z0-9_-]+$/.test(value)) throw Error("Invalid packet");
  const bytes = Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
  if (btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") !== value) throw Error("Invalid packet");
  return bytes;
}
export async function inspectPacket(text: string, challenge: Challenge): Promise<{ readonly packet: Packet; readonly fingerprint: string }> {
  if (text.length > 10000) throw Error("Invalid packet");
  const value: unknown = JSON.parse(text);
  if (!object(value) || Object.keys(value).length !== 2 || typeof value.payload !== "string" || typeof value.signature !== "string") throw Error("Invalid packet");
  const payload = decode(value.payload, 8192);
  if (decode(value.signature, 86).length !== 64) throw Error("Invalid packet");
  const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(payload));
  if (!Array.isArray(parsed) || parsed.length !== 7 || parsed[0] !== "mitomein-hyperv-host-registration-v1" || parsed[1] !== challenge.brokerOrigin
    || parsed[2] !== challenge.challenge || parsed[3] !== challenge.issuedAt || parsed[4] !== challenge.expiresAt) throw Error("Invalid packet");
  const point = decode(parsed[5], 87);
  if (point.length !== 65 || point[0] !== 4) throw Error("Invalid point");
  const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(point));
  return { packet: { payload: value.payload, signature: value.signature }, fingerprint: Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("") };
}
