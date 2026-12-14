import { parseCliLogin, parseList, parseRequest, type CliLoginDecision, type CliLoginDetail, type RequestDetail, type RequestPage } from "./model.js";

export class ApiError extends Error {
  constructor(readonly status: number) { super("Broker request failed"); }
}
export interface ConsoleApi {
  session(): Promise<boolean>;
  list(state: "pending" | "resolved", cursor?: string): Promise<RequestPage>;
  detail(id: string): Promise<RequestDetail>;
  decide(id: string, action: "approve" | "reject", contentHash: string): Promise<"saved" | "stale">;
  cliLogin(id: string): Promise<CliLoginDetail>;
  decideCliLogin(id: string, decision: CliLoginDecision): Promise<"approved" | "denied" | "stale" | "incorrect">;
  logout(): Promise<void>;
}

export function createConsoleApi(transport: typeof fetch = fetch): ConsoleApi {
  async function request(path: string, body?: object): Promise<Response> {
    return transport(`/v1/console/${path}`, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: body === undefined ? { Accept: "application/json" } : { Accept: "application/json", "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  }
  async function json(response: Response): Promise<unknown> {
    if (!response.ok) throw new ApiError(response.status);
    if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw new Error("Invalid response type");
    return response.json();
  }
  return {
    async session() {
      const response = await request("session");
      if (response.status === 401) return false;
      const data: unknown = await json(response);
      if (typeof data !== "object" || data === null || Object.keys(data).length !== 1 || !("authenticated" in data) || data.authenticated !== true) {
        throw new Error("Invalid session response");
      }
      return true;
    },
    async list(state, cursor) {
      const page = parseList(await json(await request(`requests?state=${state}${cursor === undefined ? "" : `&cursor=${encodeURIComponent(cursor)}`}`)));
      if (page.requests.some(item => (item.state === "pending") !== (state === "pending"))) throw new Error("Wrong list state");
      if (cursor !== undefined && page.nextCursor === cursor) throw new Error("Non-advancing cursor");
      return page;
    },
    async detail(id) {
      const detail = parseRequest(await json(await request(`requests/${encodeURIComponent(id)}`)));
      if (detail.content.requestId !== id) throw new Error("Request mismatch");
      return detail;
    },
    async decide(id, action, contentHash) {
      const response = await request(`requests/${encodeURIComponent(id)}/decision`, { action, contentHash });
      if (response.status === 409) return "stale";
      if (response.status !== 200) throw new ApiError(response.status);
      // Never treat a POST response as a new approval target. Read the detail again.
      return "saved";
    },
    async cliLogin(id) {
      return parseCliLogin(await json(await request(`cli-logins/${encodeURIComponent(id)}`)));
    },
    async decideCliLogin(id, decision) {
      const response = await request(`cli-logins/${encodeURIComponent(id)}/decision`, decision);
      if (response.status === 409) return "stale";
      if (response.status === 422) return "incorrect";
      if (response.status !== 200) throw new ApiError(response.status);
      const data = await json(response);
      if (typeof data !== "object" || data === null || Array.isArray(data) || Object.keys(data).length !== 1
        || !("status" in data) || (data.status !== "approved" && data.status !== "denied")) {
        throw new Error("Invalid CLI login decision response");
      }
      return data.status;
    },
    async logout() {
      const response = await request("logout", {});
      if (!response.ok) throw new ApiError(response.status);
    },
  };
}
