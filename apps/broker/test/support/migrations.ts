import { readFileSync, readdirSync } from "node:fs";
import type { Miniflare } from "miniflare";

export function readMigrations(): string[] {
  const directory = new URL("../../src/store/migrations/", import.meta.url);
  return readdirSync(directory).filter(name => name.endsWith(".sql")).sort()
    .map(name => readFileSync(new URL(name, directory), "utf8"));
}

// Tokenize only SQL structure; quoted identifiers, literals and comments are opaque.
// Trigger bodies contain statement terminators and may also contain CASE ... END.
export function splitSql(source: string): string[] {
  const tokens = /--[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/|'(?:''|[^'])*'|"(?:""|[^"])*"|`(?:``|[^`])*`|\[[^\]]*\]|[A-Za-z_][A-Za-z_0-9]*|;/g;
  const statements: string[] = [];
  let start = 0;
  let words: string[] = [];
  let trigger = false;
  let body = false;
  let depth = 0;
  for (const match of source.matchAll(tokens)) {
    const token = match[0];
    if (/^[A-Za-z_]/.test(token)) {
      const word = token.toUpperCase();
      words.push(word);
      trigger ||= /^CREATE (?:TEMP(?:ORARY)? )?TRIGGER$/.test(words.join(" "));
      if (trigger && (word === "BEGIN" || word === "CASE")) {
        if (word === "BEGIN") body = true;
        depth++;
      } else if (trigger && word === "END") depth--;
    } else if (token === ";" && (!trigger || (body && depth === 0))) {
      statements.push(source.slice(start, match.index + 1).trim());
      start = match.index + 1;
      words = [];
      trigger = false;
      body = false;
      depth = 0;
    }
  }
  const remainder = source.slice(start).trim();
  if (remainder.replace(/--[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\//g, "").trim()) {
    if (trigger && (!body || depth !== 0)) throw new Error("Unterminated SQL trigger");
    statements.push(remainder);
  }
  return statements;
}

export async function applyD1Migrations(database: D1Database): Promise<void> {
  for (const migration of readMigrations()) {
    const statements = splitSql(migration).map(sql => database.prepare(sql));
    if (statements.length) await database.batch(statements);
  }
}

// Each proxied prepare() costs a synchronous HTTP round trip from Node, so this Worker runs
// the same per-migration batches inside workerd. The SQL is embedded; requests only select a range.
export function migrationWorker(): string {
  return `const migrations = ${JSON.stringify(readMigrations().map(splitSql))};
export default { async fetch(request, env) {
  try {
    const { from, to } = await request.json();
    if (!Number.isInteger(from) || !Number.isInteger(to) || from < 0 || from >= to || to > migrations.length) {
      throw new Error("Invalid migration range");
    }
    const applied = [];
    for (const statements of migrations.slice(from, to)) {
      const results = statements.length ? await env.DB.batch(statements.map(sql => env.DB.prepare(sql))) : [];
      if (results.length !== statements.length || results.some(result => result.success !== true)) {
        throw new Error("Incomplete migration batch");
      }
      applied.push(results.length);
    }
    return Response.json({ applied });
  } catch (error) { return Response.json({ error: String(error) }, { status: 500 }); }
} };`;
}

/** Applies migrations [from, to) through migrationWorker(); rejects unless every statement is confirmed. */
export async function applyMigrationsInWorkerd(runtime: Miniflare, from = 0, to = readMigrations().length): Promise<void> {
  const response = await runtime.dispatchFetch("http://migrations.invalid/", { method: "POST", body: JSON.stringify({ from, to }) });
  const body = await response.text();
  const applied = readMigrations().slice(from, to).map(migration => splitSql(migration).length);
  if (response.status !== 200 || body !== JSON.stringify({ applied })) {
    throw new Error(`Migrations were not fully applied (${response.status}): ${body}`);
  }
}

export const schemaQuery = `SELECT type, name, sql FROM sqlite_master
  WHERE name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'
  ORDER BY type, name`;
