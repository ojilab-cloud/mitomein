import { createGithubApi, type GithubApi } from "../github/api.js";
import type { GithubInstallation } from "../github/model.js";
import { append, button, field, node, select } from "./forms.js";
import type { AuthorityProvider } from "./provider.js";

// Browser-side choices mirror the Broker's GitHub classification. The Broker revalidates every action.
const repository = ["metadata", "checks", "statuses", "contents", "pull_requests", "issues", "actions", "workflows", "administration", "secrets", "repository_hooks"];
const organization = ["organization_administration", "members", "organization_secrets", "organization_hooks", "organization_self_hosted_runners"];
const preapproved = new Set(["metadata", "checks", "statuses", "contents", "pull_requests", "issues", "actions"]);
const levels = (permission: string): string[] => ["metadata", "checks", "statuses"].includes(permission) ? ["read"] : permission === "workflows" ? ["write"] : ["read", "write"];

export function createGithubAuthorityProvider(api: Pick<GithubApi, "installations"> = createGithubApi()): AuthorityProvider {
  let installations: GithubInstallation[] = [];
  let generation = 0;
  return {
    title: "GitHub",
    async load() {
      const token = ++generation;
      const result = await api.installations();
      if (token === generation) installations = result.installations.filter(row => row.binding !== null && !row.removed && !row.suspended);
    },
    allowsPermit(capability) {
      if (!capability.resource.startsWith("github:") || !capability.operation.startsWith("github:")) return undefined;
      const permission = capability.operation.split(":")[1] ?? "";
      return preapproved.has(permission);
    },
    editor(document, add) {
      const section = node(document, "section"); section.className = "authority-provider";
      append(section, node(document, "h3", "GitHub"));
      const orgLabel = node(document, "label", "組織");
      const org = node(document, "select"); org.required = true;
      for (const row of installations) {
        const option = node(document, "option", `${row.accountLogin} (${row.accountId})`);
        option.value = String(row.accountId); append(org, option);
      }
      org.value = installations[0] === undefined ? "" : String(installations[0].accountId);
      append(orgLabel, org); append(section, orgLabel);
      const target = select(document, section, "対象", ["repository", "organization"]);
      const repo = field(document, section, "Repository ID", "number");
      const permission = select(document, section, "権限", repository);
      const level = select(document, section, "水準", levels(permission.value));
      function updateLevel(): void {
        level.replaceChildren();
        for (const value of levels(permission.value)) { const option = node(document, "option", value); option.value = value; append(level, option); }
        level.value = levels(permission.value)[0]!;
      }
      permission.addEventListener("change", updateLevel);
      target.addEventListener("change", () => {
        repo.disabled = target.value === "organization";
        repo.required = !repo.disabled;
        permission.replaceChildren();
        for (const value of target.value === "organization" ? organization : repository) { const option = node(document, "option", value); option.value = value; append(permission, option); }
        permission.value = (target.value === "organization" ? organization : repository)[0]!;
        updateLevel();
      });
      const status = node(document, "p"); status.setAttribute("role", "status");
      const addButton = button(document, "権限を追加", () => {
        const id = Number(target.value === "organization" ? org.value : repo.value);
        if (!installations.some(row => String(row.accountId) === org.value) || !Number.isSafeInteger(id) || id <= 0
          || !(target.value === "organization" ? organization : repository).includes(permission.value) || !levels(permission.value).includes(level.value)) {
          status.textContent = "入力を確認してください"; return;
        }
        status.textContent = "";
        add({ resource: `github:${target.value}:${id}`, operation: `github:${permission.value}:${level.value}` });
      });
      addButton.disabled = installations.length === 0;
      append(section, addButton, status);
      return section;
    },
  };
}
