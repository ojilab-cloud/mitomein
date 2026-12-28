import { ApiError } from "../requests/api.js";
import type { Challenge, Packet } from "./api.js";
export interface GuestTarget {
  readonly host: string; readonly vm: string; readonly uid: number; readonly workload: string; readonly thumbprint: string;
}
export interface Guest {
  readonly id: string; readonly host: string; readonly vm: string; readonly uid: string; readonly workload: string;
  readonly thumbprint: string; readonly createdAt: number; readonly revokedAt: number | null; readonly hostRevokedAt: number | null;
}
export interface GuestPoP extends Packet { readonly uid: number; readonly thumbprint: string }
export interface GuestsApi {
  read(): Promise<readonly Guest[]>;
  challenge(target: GuestTarget): Promise<Challenge>;
  register(target: GuestTarget, challenge: Challenge, pop: GuestPoP, observation: Packet): Promise<void>;
  remove(id: string): Promise<void>;
}
const object = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const time = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const identifier = (v: unknown): v is string => typeof v === "string" && /^[!-~]{1,256}$/.test(v);
const id = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9-]{36}$/.test(v);
const thumbprint = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v);
export function validGuestTarget(v: GuestTarget): boolean {
  return id(v.host) && identifier(v.vm) && time(v.uid) && v.uid <= 0xffffffff && identifier(v.workload) && thumbprint(v.thumbprint);
}
export function createGuestsApi(transport: typeof fetch = fetch): GuestsApi {
  async function request(path: string, body?: unknown, status = body === undefined ? 200 : 201) {
    const response = await transport(`/v1/console/hyperv/guests${path}`, { method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { Accept: "application/json", ...(body === undefined ? {} : { "Content-Type": "application/json" }) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== status || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid guest response");
    const value: unknown = await response.json();
    if (!object(value)) throw Error("Invalid guest response");
    return value;
  }
  return {
    async read() {
      const value = await request("");
      if (!Array.isArray(value.guests)) throw Error("Invalid guests");
      const ids = new Set<string>();
      return value.guests.map((g: unknown): Guest => {
        if (!object(g) || !id(g.id) || ids.has(g.id) || !id(g.host) || !identifier(g.vm) || !identifier(g.workload)
          || typeof g.uid !== "string" || !/^(0|[1-9]\d{0,9})$/.test(g.uid) || Number(g.uid) > 0xffffffff || !thumbprint(g.thumbprint)
          || !time(g.createdAt) || !(g.revokedAt === null || time(g.revokedAt) && g.revokedAt >= g.createdAt)
          || !(g.hostRevokedAt === null || time(g.hostRevokedAt))) throw Error("Invalid guest");
        ids.add(g.id);
        return { id: g.id, host: g.host, vm: g.vm, uid: g.uid, workload: g.workload, thumbprint: g.thumbprint,
          createdAt: g.createdAt, revokedAt: g.revokedAt, hostRevokedAt: g.hostRevokedAt };
      });
    },
    async challenge(target) {
      if (!validGuestTarget(target)) throw Error("Invalid target");
      const v = await request("/challenges", target);
      if (!thumbprint(v.challenge) || v.brokerOrigin !== location.origin || !time(v.issuedAt) || !time(v.expiresAt)
        || v.expiresAt <= v.issuedAt || v.expiresAt > v.issuedAt + 300) throw Error("Invalid challenge");
      return { challenge: v.challenge, brokerOrigin: v.brokerOrigin, issuedAt: v.issuedAt, expiresAt: v.expiresAt };
    },
    async register(target, challenge, pop, observation) {
      const { challenge: nonce, issuedAt, expiresAt } = challenge;
      if (!id((await request("", { target, challenge: nonce, issuedAt, expiresAt, pop, observation, confirmed: true })).id)) throw Error("Invalid registration");
    },
    async remove(guestId) {
      const value = await request("/removals", { id: guestId, confirmed: true }, 200);
      if (value.id !== guestId || value.revoked !== true) throw Error("Invalid removal");
    },
  };
}
function encoded(v: unknown, maximum: number, length?: number): v is string {
  if (typeof v !== "string" || !v || v.length > maximum || !/^[A-Za-z0-9_-]+$/.test(v)) return false;
  const decoded = atob(v.replace(/-/g, "+").replace(/_/g, "/"));
  return (length === undefined || decoded.length === length)
    && btoa(decoded).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") === v;
}
/** Transport parsing only. The Broker verifies both signatures and the fixed target. */
export function readGuestPackets(popText: string, observationText: string, target: GuestTarget): { pop: GuestPoP; observation: Packet } {
  if (popText.length > 22000 || observationText.length > 6000) throw Error("Invalid packet");
  const p: unknown = JSON.parse(popText), o: unknown = JSON.parse(observationText);
  if (!object(p) || Object.keys(p).length !== 4 || !encoded(p.payload, 16384) || !encoded(p.signature, 4412, 3309)
    || p.uid !== target.uid || p.thumbprint !== target.thumbprint || !object(o) || Object.keys(o).length !== 2
    || !encoded(o.payload, 5462) || atob(o.payload.replace(/-/g, "+").replace(/_/g, "/")).length > 4096 || !encoded(o.signature, 86, 64)) throw Error("Invalid packet");
  return { pop: { payload: p.payload, signature: p.signature, uid: target.uid, thumbprint: target.thumbprint },
    observation: { payload: o.payload, signature: o.signature } };
}
/** Exactly the seven CLI stdin members: neither UID nor thumbprint is caller-supplied to the signer. */
export function guestCliChallenge(target: GuestTarget, challenge: Challenge) {
  return { ...challenge, host: target.host, vm: target.vm, workload: target.workload };
}
