import { ApiError } from "../requests/api.js";
import { parseGithubAuthorizeUrl, parseGithubIdentity, type GithubIdentity } from "./model.js";

export interface GithubApi {
  identity(): Promise<GithubIdentity>;
  link(): Promise<string>;
}
export function createGithubApi(transport: typeof fetch = fetch): GithubApi {
  async function request(link = false): Promise<unknown> {
    const response = await transport(`/v1/console/github${link ? "/link" : ""}`, {
      method: link ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: link ? { Accept: "application/json", "Content-Type": "application/json" } : { Accept: "application/json" },
      ...(link ? { body: "{}" } : {}),
    });
    if (!response.ok) throw new ApiError(response.status);
    if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw new Error("Invalid response type");
    return response.json();
  }
  return {
    async identity() { return parseGithubIdentity(await request()); },
    async link() { return parseGithubAuthorizeUrl(await request(true)); },
  };
}
