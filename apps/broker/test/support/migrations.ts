import { readFileSync, readdirSync } from "node:fs";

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

export const schemaQuery = `SELECT type, name, sql FROM sqlite_master
  WHERE name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'
  ORDER BY type, name`;
