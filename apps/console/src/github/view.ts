import { append, button, element } from "../requests/view.js";
import type { GithubIdentity, GithubInstallations } from "./model.js";

export function renderGithubInstallations(document: Document, data: GithubInstallations, linked: boolean,
  actions: { install(url: string): void; bind(id: number): void; unbind(id: string): void }): HTMLElement {
  const article = element(document, "article");
  append(article, element(document, "h2", "組織"));
  if (data.installUrl !== null) {
    const url = data.installUrl;
    append(article, button(document, "インストール", () => actions.install(url)));
  }
  const list = element(document, "ul");
  for (const row of data.installations) {
    const item = element(document, "li");
    append(item, element(document, "h3", row.accountLogin));
    const details = element(document, "dl");
    for (const [label, value] of [["組織 ID", String(row.accountId)], ["Installation ID", String(row.installationId)]]) {
      append(details, element(document, "dt", label), element(document, "dd", value));
    }
    append(item, details);
    if (row.suspended) append(item, element(document, "p", "停止"));
    if (row.removed) append(item, element(document, "p", "削除済み"));
    if (row.binding !== null) {
      const id = row.binding.id;
      append(item, element(document, "p", "連携済み"), button(document, "解除", () => actions.unbind(id)));
    } else if (linked && !row.suspended && !row.removed) {
      append(item, button(document, "連携", () => actions.bind(row.installationId)));
    }
    append(list, item);
  }
  append(article, list);
  return article;
}

export function renderGithubIdentity(document: Document, identity: GithubIdentity): HTMLElement {
  const article = element(document, "article");
  append(article, element(document, "h2", "GitHub"), element(document, "p", identity.linked === null ? "未連携" : "連携済み"));
  const list = element(document, "dl");
  const rows: [string, string][] = [["期待 ID", identity.expectedUserId === null ? "未登録" : String(identity.expectedUserId)]];
  if (identity.linked !== null) {
    rows.push(["login", identity.linked.login], ["id", String(identity.linked.userId)],
      ["連携日時", new Date(identity.linked.linkedAt * 1000).toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC"]);
  }
  for (const [label, value] of rows) append(list, element(document, "dt", label), element(document, "dd", value));
  append(article, list);
  return article;
}
