import { createSignal, For, onCleanup } from "solid-js";
import { createGithubApi, type GithubApi } from "../github/api.js";
import type { GithubInstallation } from "../github/model.js";
import type { AuthorityProvider } from "./provider.js";

const repository = ["metadata", "checks", "statuses", "contents", "pull_requests", "issues", "actions", "workflows", "administration", "secrets", "repository_hooks"];
const organization = ["organization_administration", "members", "organization_secrets", "organization_hooks", "organization_self_hosted_runners"];
const preapproved = new Set(["metadata", "checks", "statuses", "contents", "pull_requests", "issues", "actions"]);
const levels = (permission: string): string[] => ["metadata", "checks", "statuses"].includes(permission) ? ["read"] : permission === "workflows" ? ["write"] : ["read", "write"];

export function createGithubAuthorityProvider(api: Pick<GithubApi, "installations"> = createGithubApi()): AuthorityProvider {
  let installations: GithubInstallation[] = [];
  return {
    title: "GitHub",
    async load() { const result = await api.installations(); installations = result.installations.filter(row => row.binding !== null && !row.removed && !row.suspended); },
    resources() { return installations.map(row => ({ resource: `github:organization:${row.accountId}`, label: `${row.accountLogin} (${row.accountId})` })); },
    allowsPermit(capability) {
      if (!capability.resource.startsWith("github:") || !capability.operation.startsWith("github:")) return undefined;
      if (capability.resource.startsWith("github:repositories:")) return /^github:repositories:[1-9][0-9]*$/.test(capability.resource)
        && Number.isSafeInteger(Number(capability.resource.split(":")[2]))
        && repository.some(permission => preapproved.has(permission) && levels(permission).some(level => capability.operation === `github:${permission}:${level}`));
      return preapproved.has(capability.operation.split(":")[1] ?? "");
    },
    editor(_document, add) {
      let active = true; onCleanup(() => { active = false; });
      let org!: HTMLSelectElement; let repo!: HTMLInputElement; let permission!: HTMLSelectElement; let level!: HTMLSelectElement; let target!: HTMLSelectElement;
      const [kind, setKind] = createSignal("repository"); const [selected, setSelected] = createSignal("metadata"); const [status, setStatus] = createSignal("");
      const choices = () => kind() === "organization" ? organization : repository;
      return <section class="authority-provider"><h3>GitHub</h3>
        <label>組織<select ref={org} required><For each={installations}>{row => <option value={String(row.accountId)}>{row.accountLogin} ({row.accountId})</option>}</For></select></label>
        <p>組織の全リポジトリの読み取り: 現在の全リポジトリと今後作成・移管されるリポジトリが対象です。metadata と contents の読み取りのみを Permit（個別承認なし）として下書きに追加します。既存ルールの効果は上書きしません。保存と版の承認は別途必要です。</p>
        <p>GitHub App と本人がアクセスできる範囲に限ります。書き込みや組織管理は追加しません。</p>
        <button type="button" disabled={installations.length === 0} on:click={() => { if (!active || !org.isConnected) return; const id = Number(org.value); if (!Number.isSafeInteger(id) || id <= 0 || !installations.some(row => String(row.accountId) === org.value)) return; for (const name of ["metadata", "contents"]) add({ resource: `github:repositories:${id}`, operation: `github:${name}:read` }, "Permit"); }}>組織の全リポジトリの読み取りを追加</button>
        <details><summary>権限を個別に追加（詳細）</summary>
          <label>対象<select ref={target} required on:change={() => { setKind(target.value); setSelected(choices()[0]!); permission.value = choices()[0]!; level.value = levels(selected())[0]!; }}><For each={["repository", "organization", "repositories"]}>{value => <option>{value}</option>}</For></select></label>
          <p>repository = 個別リポジトリ、organization = 組織の操作、repositories = 組織の現在・将来の全リポジトリ（書き込みを含む）。</p>
          <label>Repository ID<input ref={repo} type="number" min="1" step="1" required={kind() === "repository"} disabled={kind() !== "repository"}/></label>
          <label>権限<select ref={permission} required on:change={() => { setSelected(permission.value); level.value = levels(selected())[0]!; }}><For each={choices()}>{value => <option>{value}</option>}</For></select></label>
          <label>水準<select ref={level} required><For each={levels(selected())}>{value => <option>{value}</option>}</For></select></label>
          <button type="button" disabled={installations.length === 0} on:click={() => {
            if (!active || !target.isConnected) return;
            const id = Number(target.value === "repository" ? repo.value : org.value);
            if (!["repository", "organization", "repositories"].includes(target.value) || !installations.some(row => String(row.accountId) === org.value) || !Number.isSafeInteger(id) || id <= 0 || !choices().includes(permission.value) || !levels(permission.value).includes(level.value)) { setStatus("入力を確認してください"); return; }
            setStatus(""); add({ resource: `github:${target.value}:${id}`, operation: `github:${permission.value}:${level.value}` });
          }}>権限を追加</button><p role="status">{status()}</p>
        </details>
      </section>;
    },
  };
}
