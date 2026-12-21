import { stateLabels, type CliLoginDetail, type RequestDetail } from "./model.js";

export function element<K extends keyof HTMLElementTagNameMap>(document: Document, tag: K, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}
export function append(parent: HTMLElement, ...children: HTMLElement[]): void {
  for (const child of children) parent.appendChild(child);
}
export function button(document: Document, text: string, action: () => void): HTMLButtonElement {
  const node = element(document, "button", text);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}
function time(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC";
}
function section(document: Document, parent: HTMLElement, title: string, rows: [string, string][]): void {
  const section = element(document, "section");
  append(section, element(document, "h3", title));
  const list = element(document, "dl");
  for (const [label, value] of rows) append(list, element(document, "dt", label), element(document, "dd", value));
  append(section, list);
  append(parent, section);
}

export function renderCliLogin(document: Document, detail: CliLoginDetail): HTMLElement {
  const article = element(document, "article");
  append(article, element(document, "h1", "CLI ログインの確認"));
  section(document, article, "開始元の情報", [
    ["端末名（自己申告・未検証）", detail.label],
    ["開始元 IP", detail.initiatorIp ?? "情報なし"], ["開始元の国", detail.initiatorCountry ?? "情報なし"],
    ["開始時刻", time(detail.createdAt)], ["ログイン手続きの期限", time(detail.expiresAt)],
    ["Workload Session の有効期間", `${detail.sessionLifetimeSeconds} 秒`],
  ]);
  return article;
}

export function renderDetail(document: Document, detail: RequestDetail): HTMLElement {
  const article = element(document, "article");
  const c = detail.content;
  append(article, element(document, "h1", "申請の確認"), element(document, "p", stateLabels[detail.state]));
  section(document, article, "Broker が確認した主体", [
    ["申請者（Workload）", c.workload], ["委譲者（Delegator）", c.delegator],
    ["委譲先", c.workload], ["認証情報の受領者", c.recipient],
  ]);
  section(document, article, "Workload の自己申告（未検証）", [
    ["作業の目的", c.intent], ["実行環境", c.environment],
  ]);
  section(document, article, "Broker が確認した対象・実効権限", [
    ["GitHub Installation ID", String(c.github.installationId)],
    ["Organization ID", String(c.github.organizationId)], ["Repository IDs", c.github.repositoryIds.join(", ")],
    ...Object.entries(c.github.permissions).map(([name, level]): [string, string] => [name, level]),
    ...c.capabilities.flatMap((capability): [string, string][] => [
      ["Capability の対象", capability.resource], ["Capability の操作", capability.operation],
    ]),
  ]);
  section(document, article, "付随する操作と影響（Broker の補足）", detail.impacts.map(impact => ["影響", impact]));
  section(document, article, "期限と発行条件", [
    ["承認期限", time(c.approvalExpiresAt)],
    ["認証情報を取得できる期間の上限（Grant 期限）", time(c.grantExpiresAt)],
    ["取得後のトークン自体の最長有効期間", `${c.providerMaxDurationSeconds} 秒（Provider の上限）`],
    ["発行回数の上限", String(c.maxIssuances)],
    ["失効の限界", "発行済みトークンの早期失効保証なし・利用先の鍵やアクセス権は残存し得る"],
  ]);
  if (detail.resolvedAt !== null) append(article, element(document, "p", `判断・終了日時: ${time(detail.resolvedAt)}`));
  const identifiers = element(document, "details");
  append(identifiers, element(document, "summary", "識別情報"),
    element(document, "p", `申請 ID: ${c.requestId}`),
    element(document, "p", `表示内容のハッシュ: ${detail.contentHash}`));
  append(article, identifiers);
  return article;
}
