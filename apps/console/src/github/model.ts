export interface GithubIdentity {
  expectedUserId: number | null;
  linked: { userId: number; login: string; linkedAt: number } | null;
}

function record(value: unknown, keys: string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)
    || Object.keys(value).length !== keys.length || keys.some(key => !Object.hasOwn(value, key))) {
    throw new Error("Invalid GitHub response");
  }
  return value as Record<string, unknown>;
}
function positiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}
export function parseGithubIdentity(value: unknown): GithubIdentity {
  const data = record(value, ["expectedUserId", "linked"]);
  if (data.expectedUserId !== null && !positiveInteger(data.expectedUserId)) throw new Error("Invalid expected GitHub ID");
  if (data.linked === null) return { expectedUserId: data.expectedUserId, linked: null };
  const linked = record(data.linked, ["userId", "login", "linkedAt"]);
  if (!positiveInteger(linked.userId) || linked.userId !== data.expectedUserId
    || typeof linked.login !== "string" || linked.login.length === 0
    || !positiveInteger(linked.linkedAt) || linked.linkedAt > 8640000000000) {
    throw new Error("Invalid linked GitHub identity");
  }
  return { expectedUserId: data.expectedUserId, linked: { userId: linked.userId, login: linked.login, linkedAt: linked.linkedAt } };
}
export function parseGithubAuthorizeUrl(value: unknown): string {
  const data = record(value, ["authorizeUrl"]);
  if (typeof data.authorizeUrl !== "string") throw new Error("Invalid GitHub authorization URL");
  const url = new URL(data.authorizeUrl);
  if (url.origin !== "https://github.com" || url.pathname !== "/login/oauth/authorize"
    || url.username !== "" || url.password !== "" || url.hash !== "") throw new Error("Invalid GitHub authorization URL");
  return data.authorizeUrl;
}
