import { createGithubApi, type GithubApi } from "../github/api.js";
import type { GithubInstallation } from "../github/model.js";
import { append, button, field, node, select } from "./forms.js";
import type { AuthorityProvider } from "./provider.js";

// Browser-side choices mirror the Broker's GitHub classification. The Broker revalidates every action.
const repository = ["metadata", "checks", "statuses", "contents", "pull_requests", "issues", "actions", "workflows", "administration", "secrets", "repository_hooks"];
const repositoryReads = ["metadata", "contents"];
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
      if (capability.resource.startsWith("github:repositories:")) return /^github:repositories:[1-9][0-9]*$/.test(capability.resource)
        && Number.isSafeInteger(Number(capability.resource.split(":")[2]))
        && repositoryReads.some(permission => capability.operation === `github:${permission}:read`);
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
      append(section, node(document, "p", "組織の全リポジトリの読み取り: 現在の全リポジトリと今後作成・移管されるリポジトリが対象です。metadata と contents の読み取りのみを Permit（個別承認なし）として下書きに追加します。既存ルールの効果は上書きしません。保存と版の承認は別途必要です。"));
      append(section, node(document, "p", "GitHub App と本人がアクセスできる範囲に限ります。書き込みや組織管理は追加しません。"));
      const preset = button(document, "組織の全リポジトリの読み取りを追加", () => {
        const id = Number(org.value);
        if (!Number.isSafeInteger(id) || id <= 0 || !installations.some(row => String(row.accountId) === org.value)) return;
        for (const permission of repositoryReads) add({ resource: `github:repositories:${id}`, operation: `github:${permission}:read` }, "Permit");
      });
      preset.disabled = installations.length === 0;
      append(section, preset);
      const manual = node(document, "details");
      append(manual, node(document, "summary", "権限を個別に追加（詳細）")); append(section, manual);
      const target = select(document, manual, "対象", ["repository", "organization", "repositories"]);
      append(manual, node(document, "p", "repository = 個別リポジトリ、organization = 組織の操作、repositories = 組織の現在・将来の全リポジトリ（読み取りのみ）。"));
      const repo = field(document, manual, "Repository ID", "number");
      const permission = select(document, manual, "権限", repository);
      const level = select(document, manual, "水準", levels(permission.value));
      function updateLevel(): void {
        level.replaceChildren();
        for (const value of target.value === "repositories" ? ["read"] : levels(permission.value)) { const option = node(document, "option", value); option.value = value; append(level, option); }
        level.value = levels(permission.value)[0]!;
      }
      permission.addEventListener("change", updateLevel);
      target.addEventListener("change", () => {
        repo.disabled = target.value !== "repository";
        repo.required = !repo.disabled;
        permission.replaceChildren();
        for (const value of target.value === "organization" ? organization : target.value === "repositories" ? repositoryReads : repository) { const option = node(document, "option", value); option.value = value; append(permission, option); }
        permission.value = (target.value === "organization" ? organization : target.value === "repositories" ? repositoryReads : repository)[0]!;
        updateLevel();
      });
      const status = node(document, "p"); status.setAttribute("role", "status");
      const addButton = button(document, "権限を追加", () => {
        const id = Number(target.value === "repository" ? repo.value : org.value);
        if (!["repository", "organization", "repositories"].includes(target.value)
          || !installations.some(row => String(row.accountId) === org.value) || !Number.isSafeInteger(id) || id <= 0
          || !(target.value === "organization" ? organization : target.value === "repositories" ? repositoryReads : repository).includes(permission.value)
          || !(target.value === "repositories" ? ["read"] : levels(permission.value)).includes(level.value)) {
          status.textContent = "入力を確認してください"; return;
        }
        status.textContent = "";
        add({ resource: `github:${target.value}:${id}`, operation: `github:${permission.value}:${level.value}` });
      });
      addButton.disabled = installations.length === 0;
      append(manual, addButton, status);
      return section;
    },
  };
}
