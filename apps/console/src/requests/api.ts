import { parseCliLogin, parseHistory, parsePending, parseReview, token, type Application, type ApplicationPage, type CliLoginDecision, type CliLoginDetail } from "./model.js";

export class ApiError extends Error {
  constructor(readonly status: number) { super("Broker request failed"); }
}
const refusals = ["already_decided", "not_awaiting_decision", "basis_changed", "not_approved", "already_withdrawn", "inactive_registration", "review_changed"] as const;
/** Why the Broker recorded nothing. */
export type Refusal = typeof refusals[number];
export interface ConsoleApi {
  session(): Promise<boolean>;
  cliLogin(id: string): Promise<CliLoginDetail>;
  decideCliLogin(id: string, decision: CliLoginDecision): Promise<"approved" | "denied" | "stale" | "incorrect">;
  logout(): Promise<void>;
  /** Rejects unless the Broker offers request review to the current session. */
  probe(): Promise<void>;
  pending(): Promise<ApplicationPage>;
  history(before?: string): Promise<ApplicationPage>;
  review(id: string): Promise<Application>;
  decide(id: string, action: "approve" | "reject", reviewHash: string): Promise<Refusal | null>;
  withdrawApproval(id: string): Promise<Refusal | null>;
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
  async function json(response: Response, status = 200): Promise<unknown> {
    if (!response.ok && response.status !== status) throw new ApiError(response.status);
    if (response.status !== status || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid response");
    return response.json();
  }
  const get = async (path: string) => json(await request(path));
  async function post(path: string, body: object, recorded: (value: Record<string, unknown>) => boolean): Promise<Refusal | null> {
    const response = await request(path, body);
    const value = await json(response, response.status === 409 ? 409 : 200) as Record<string, unknown> | null;
    if (response.status === 409) {
      const refusal = refusals.find(name => name === value?.reason);
      if (!refusal) throw new ApiError(409);
      return refusal;
    }
    if (!value || !recorded(value)) throw Error("Invalid mutation response");
    return null;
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
    async probe() {
      const response = await transport("/v1/console/requests", { method: "HEAD", credentials: "same-origin", cache: "no-store", redirect: "error" });
      if (response.status !== 200) throw new ApiError(response.status);
    },
    pending: async () => parsePending(await get("requests")),
    async history(before) {
      const page = parseHistory(await get(`requests/history${before === undefined ? "" : `?before=${encodeURIComponent(before)}`}`));
      if (before !== undefined && page.next === before) throw Error("Non-advancing cursor");
      return page;
    },
    review: async id => parseReview(await get(`requests/${token(id)}`), id),
    decide: (id, action, reviewHash) => post(`requests/${token(id)}/decision`, { action, reviewHash },
      value => value.id === id && value.outcome === (action === "approve" ? "approved" : "rejected") && Number.isSafeInteger(value.decidedAt)),
    withdrawApproval: id => post(`requests/${token(id)}/withdrawal`, {}, value => value.id === id && Number.isSafeInteger(value.withdrawnAt)),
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
