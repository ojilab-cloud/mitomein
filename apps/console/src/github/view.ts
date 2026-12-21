import { append, button, element } from "../requests/view.js";
import type { GithubIdentity, GithubInstallations } from "./model.js";

export function renderGithubInstallations(document: Document, data: GithubInstallations, linked: boolean,
  actions: { install(url: string): void; bind(id: number): void; unbind(id: string): void }): HTMLElement {
  const article = element(document, "article");
  append(article, element(document, "h2", "組織"));
  const list = element(document, "ul");
  const candidates = element(document, "div");
  let expanded = false;
  const toggle = button(document, "組織を連携", () => {
    expanded = !expanded;
    toggle.textContent = expanded ? "閉じる" : "組織を連携";
    toggle.setAttribute("aria-expanded", String(expanded));
    render();
  });
  toggle.setAttribute("aria-expanded", "false");
  function render(): void {
    list.replaceChildren();
    candidates.replaceChildren();
    if (expanded && data.installUrl !== null) {
      const url = data.installUrl;
      append(candidates, button(document, "インストール", () => actions.install(url)));
    }
    for (const row of data.installations) {
      if (row.binding === null && (!expanded || !linked || row.suspended || row.removed)) continue;
      const item = element(document, "li");
      append(item, element(document, "h3", row.accountLogin));
      const details = element(document, "dl");
      for (const [label, value] of [["組織 ID", String(row.accountId)], ["Installation ID", String(row.installationId)]]) {
        append(details, element(document, "dt", label), element(document, "dd", value));
      }
      const identifiers = element(document, "details");
      append(identifiers, element(document, "summary", "識別情報"), details);
      append(item, identifiers);
      if (row.suspended) append(item, element(document, "p", "停止"));
      if (row.removed) append(item, element(document, "p", "削除済み"));
      if (row.binding !== null) {
        const id = row.binding.id;
        append(item, element(document, "p", "連携済み"), button(document, "解除", () => actions.unbind(id)));
      } else {
        append(item, button(document, "連携", () => actions.bind(row.installationId)));
      }
      append(list, item);
    }
  }
  render();
  append(article, list, candidates, toggle);
  return article;
}

export function renderGithubIdentity(document: Document, identity: GithubIdentity): HTMLElement {
  const article = element(document, "article");
  append(article, element(document, "h1", "GitHub"), element(document, "p", identity.linked === null ? "未連携" : "連携済み"));
  if (identity.linked === null) return article;
  const list = element(document, "dl");
  const rows: [string, string][] = [["アカウント", identity.linked.login],
    ["連携日時", new Date(identity.linked.linkedAt * 1000).toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC"]];
  for (const [label, value] of rows) append(list, element(document, "dt", label), element(document, "dd", value));
  const identifiers = element(document, "details");
  append(identifiers, element(document, "summary", "識別情報"), element(document, "p", `GitHub ID: ${identity.linked.userId}`));
  append(article, list, identifiers);
  return article;
}
