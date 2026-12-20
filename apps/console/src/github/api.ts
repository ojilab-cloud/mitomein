import { ApiError } from "../requests/api.js";
import { parseGithubAuthorizeUrl, parseGithubIdentity, parseGithubInstallations, type GithubIdentity, type GithubInstallations } from "./model.js";

export interface GithubApi {
  identity(): Promise<GithubIdentity>;
  link(): Promise<string>;
  unlink(): Promise<GithubIdentity>;
  installations(): Promise<GithubInstallations>;
  bind(installationId: number): Promise<string>;
  unbind(bindingId: string): Promise<void>;
}
export function createGithubApi(transport: typeof fetch = fetch): GithubApi {
  async function request(path = "", body?: object): Promise<unknown> {
    const response = await transport(`/v1/console/github${path}`, {
      method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: body === undefined ? { Accept: "application/json" } : { Accept: "application/json", "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok) throw new ApiError(response.status);
    if (path === "/bindings/unbind") {
      if (response.status !== 204) throw new Error("Invalid unbind response");
      return;
    }
    if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw new Error("Invalid response type");
    return response.json();
  }
  return {
    async identity() { return parseGithubIdentity(await request()); },
    async link() { return parseGithubAuthorizeUrl(await request("/link", {})); },
    async unlink() { return parseGithubIdentity(await request("/unlink", {})); },
    async installations() { return parseGithubInstallations(await request("/installations")); },
    async bind(installationId) { return parseGithubAuthorizeUrl(await request("/bindings", { installationId })); },
    async unbind(bindingId) { await request("/bindings/unbind", { bindingId }); },
  };
}
