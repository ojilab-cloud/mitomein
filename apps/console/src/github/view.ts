import { append, element } from "../requests/view.js";
import type { GithubIdentity } from "./model.js";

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
