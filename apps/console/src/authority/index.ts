import { mountAuthority as mount, type AuthorityOptions, type AuthorityScreen } from "./app.js";
import { createAuthorityApi, type AuthorityApi } from "./api.js";
import { createGithubAuthorityProvider } from "./github.js";

/** Mount in a shell-owned outlet. start() probes administrator access; stop() invalidates retained controls. */
export function mountAuthority(root: HTMLElement, api: AuthorityApi = createAuthorityApi(), options: AuthorityOptions = {}): AuthorityScreen {
  return mount(root, api, { ...options, providers: options.providers ?? [createGithubAuthorityProvider()] });
}
export type { AuthorityOptions, AuthorityScreen } from "./app.js";
export { createAuthorityApi, createAuthorityId, type AuthorityApi } from "./api.js";
export { createGithubAuthorityProvider } from "./github.js";
export type { AuthorityProvider } from "./provider.js";
export type { AuthorityState, Mutation } from "./model.js";
