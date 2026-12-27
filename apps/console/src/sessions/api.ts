import { ApiError } from "../requests/api.js";
export interface CliSession { readonly id: string; readonly label: string; readonly expiresAt: number }
export interface SessionsApi { read(): Promise<readonly CliSession[]>; revoke(id: string): Promise<void> }
export function createSessionsApi(transport: typeof fetch = fetch): SessionsApi {
  async function request(body?: { sessionId: string }): Promise<unknown> {
    const response = await transport("/v1/console/cli-sessions", { method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: body ? { Accept: "application/json", "Content-Type": "application/json" } : { Accept: "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status !== 200 || response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid sessions response");
    return response.json();
  }
  return {
    async read() {
      const value = await request() as { sessions?: unknown };
      if (!value || !Array.isArray(value.sessions)) throw Error("Invalid sessions");
      const ids = new Set<string>();
      return value.sessions.map((item: unknown) => {
        if (typeof item !== "object" || item === null) throw Error("Invalid session");
        const session = item as CliSession;
        if (typeof session.id !== "string" || !session.id || ids.has(session.id) || typeof session.label !== "string" || !Number.isSafeInteger(session.expiresAt) || session.expiresAt < 0) throw Error("Invalid session");
        ids.add(session.id);
        return { id: session.id, label: session.label, expiresAt: session.expiresAt };
      });
    },
    async revoke(sessionId) {
      const value = await request({ sessionId }) as { sessionId?: unknown; sessionRevoked?: unknown; tokenRevocation?: unknown };
      if (!value || value.sessionId !== sessionId || value.sessionRevoked !== true || value.tokenRevocation !== "unconfirmed") throw Error("Invalid revocation response");
    },
  };
}
