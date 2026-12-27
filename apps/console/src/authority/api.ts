import { ApiError } from "../requests/api.js";
import { parseAuthorityState, parsePermissions, record, type AuthorityState, type DiscoveredPermission, type Mutation } from "./model.js";
export interface AuthorityApi { read(): Promise<AuthorityState>; mutate(body: Mutation): Promise<void>; permissions(): Promise<DiscoveredPermission[]> }
export function createAuthorityApi(transport: typeof fetch = fetch): AuthorityApi {
  async function request(path: string, body?: Mutation): Promise<unknown> {
    const response = await transport(`/v1/console/${path}`, { method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error", headers: body === undefined ? { Accept: "application/json" } : { Accept: "application/json", "Content-Type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== (body === undefined ? 200 : 201) || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid delegation response");
    return response.json();
  }
  return {
    async read() { return parseAuthorityState(await request("delegation")); },
    async permissions() { return parsePermissions(await request("permissions")); },
    async mutate(body) { const result = record(await request("delegation", body)); if (Object.keys(result).length !== 1 || typeof result.id !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(result.id) || (body.kind === "policy_revoke" || body.kind === "set_retire") && result.id !== body.id) throw Error("Invalid mutation result"); },
  };
}
