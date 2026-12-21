import { ApiError } from "../requests/api.js";
import { parseAction, parseAuthorityState, record, type AuthorityState, type Mutation } from "./model.js";

export interface AuthorityApi {
  read(): Promise<AuthorityState>;
  mutate(body: Mutation): Promise<void>;
}
export function createAuthorityApi(transport: typeof fetch = fetch): AuthorityApi {
  async function request(body?: Mutation): Promise<unknown> {
    const response = await transport(`/v1/console/admin${body === undefined ? "" : "/actions"}`, {
      method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: body === undefined ? { Accept: "application/json" } : { Accept: "application/json", "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok) throw new ApiError(response.status);
    if ((body === undefined && response.status !== 200) || (body !== undefined && response.status !== 200 && response.status !== 201)
      || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw new Error("Invalid authority response");
    return response.json();
  }
  return {
    async read() { return parseAuthorityState(await request()); },
    async mutate(body) {
      const action = parseAction(record(await request(body)).action);
      if (action.id !== body.id || action.kind !== body.kind || action.targetId !== body.targetId || action.targetHumanId !== body.targetHumanId) throw new Error("Action mismatch");
    },
  };
}

/** 32 random bytes yield the API's 43-character base64url operation/basis ID. */
export function createAuthorityId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
