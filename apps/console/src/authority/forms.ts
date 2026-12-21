export function node<K extends keyof HTMLElementTagNameMap>(document: Document, tag: K, text?: string): HTMLElementTagNameMap[K] {
  const value = document.createElement(tag);
  if (text !== undefined) value.textContent = text;
  return value;
}
export function append(parent: Node, ...children: Node[]): void { for (const child of children) parent.appendChild(child); }
export function button(document: Document, text: string, action: () => void): HTMLButtonElement {
  const value = node(document, "button", text);
  value.type = "button";
  value.addEventListener("click", action);
  return value;
}
export function field(document: Document, parent: HTMLElement, title: string, type: string, value = ""): HTMLInputElement {
  const label = node(document, "label", title);
  const input = node(document, "input");
  input.type = type; input.value = value; input.required = true;
  if (type === "number") { input.min = "1"; input.step = "1"; }
  append(label, input); append(parent, label);
  return input;
}
export function select(document: Document, parent: HTMLElement, title: string, choices: readonly string[], value?: string): HTMLSelectElement {
  const label = node(document, "label", title);
  const input = node(document, "select");
  input.required = true;
  for (const choice of choices) { const option = node(document, "option", choice); option.value = choice; append(input, option); }
  input.value = value ?? choices[0] ?? "";
  append(label, input); append(parent, label);
  return input;
}
export function deadline(input: HTMLInputElement, now: number): number {
  const value = Date.parse(input.value) / 1000;
  if (!Number.isSafeInteger(value) || value <= now) throw new Error("invalid deadline");
  return value;
}
export function localDate(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (!Number.isFinite(date.getTime())) return "";
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
  return Number.isFinite(local.getTime()) ? local.toISOString().slice(0, 19) : "";
}
export function time(seconds: number): string {
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.getTime()) ? date.toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC" : `${seconds} Unix 秒`;
}
