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
