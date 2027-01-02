import { ApiError } from "../requests/api.js";
import { parseHistory, parsePending, parsePolicies, parseReview, token, type Application, type ApplicationPage, type PolicyDraft, type PolicyList } from "./model.js";

const refusals = ["already_decided", "not_awaiting_decision", "basis_changed", "not_approved", "already_withdrawn", "inactive_registration", "review_changed"] as const;
/** Why the Broker recorded nothing. */
export type Refusal = typeof refusals[number];
/** A mutation resolves to null once recorded. Any rejection leaves the outcome unknown, except for a 400. */
export interface AssertionsApi {
  /** Rejects unless the Broker offers this management to the current session. */
  probe(): Promise<void>;
  policies(): Promise<PolicyList>;
  confirmPolicy(draft: PolicyDraft): Promise<Refusal | null>;
  withdrawPolicy(id: string): Promise<Refusal | null>;
  pending(): Promise<ApplicationPage>;
  history(before?: string): Promise<ApplicationPage>;
  review(id: string): Promise<Application>;
  decide(id: string, action: "approve" | "reject", reviewHash: string): Promise<Refusal | null>;
  withdrawApproval(id: string): Promise<Refusal | null>;
}

export function createAssertionsApi(transport: typeof fetch = fetch): AssertionsApi {
  function request(path: string, body?: object): Promise<Response> {
    return transport(`/v1/console/assertions/${path}`, { method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  }
  async function json(response: Response, status: number): Promise<unknown> {
    if (!response.ok && response.status !== status) throw new ApiError(response.status);
    if (response.status !== status || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid response");
    return response.json();
  }
  const get = async (path: string) => json(await request(path), 200);
  async function post(path: string, body: object, recorded: (value: Record<string, unknown>) => boolean, status = 200): Promise<Refusal | null> {
    const response = await request(path, body);
    const value = await json(response, response.status === 409 ? 409 : status) as Record<string, unknown> | null;
    if (response.status === 409) {
      const refusal = refusals.find(name => name === value?.reason);
      if (!refusal) throw new ApiError(409);
      return refusal;
    }
    if (!value || !recorded(value)) throw Error("Invalid mutation response");
    return null;
  }
  const withdraw = (path: string, id: string) =>
    post(`${path}/${token(id)}/withdrawal`, {}, value => value.id === id && Number.isSafeInteger(value.withdrawnAt));
  return {
    async probe() {
      const response = await transport("/v1/console/assertions/policies", { method: "HEAD", credentials: "same-origin", cache: "no-store", redirect: "error" });
      if (response.status !== 200) throw new ApiError(response.status);
    },
    policies: async () => parsePolicies(await get("policies")),
    confirmPolicy: draft => post("policies", draft, value => !!token(value.id), 201),
    withdrawPolicy: id => withdraw("policies", id),
    pending: async () => parsePending(await get("applications")),
    async history(before) {
      const page = parseHistory(await get(`applications/history${before === undefined ? "" : `?before=${encodeURIComponent(before)}`}`));
      if (before !== undefined && page.next === before) throw Error("Non-advancing cursor");
      return page;
    },
    review: async id => parseReview(await get(`applications/${token(id)}`), id),
    decide: (id, action, reviewHash) => post(`applications/${token(id)}/decision`, { action, reviewHash },
      value => value.id === id && value.outcome === (action === "approve" ? "approved" : "rejected") && Number.isSafeInteger(value.decidedAt)),
    withdrawApproval: id => withdraw("applications", id),
  };
}
