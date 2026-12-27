import { DatabaseSync } from "node:sqlite";
import { expect, it } from "vitest";
import { readMigrations, schemaQuery, splitSql } from "./migrations.js";

it("preserves semicolons in literals, identifiers, comments and multi-statement triggers", () => {
  const source = `-- A comment with ; BEGIN END
    CREATE TABLE "source;table" (value TEXT);
    /* CREATE TRIGGER misleading BEGIN ; END; */
    CREATE TABLE [output;table] (value TEXT);
    CREATE TEMPORARY TRIGGER copy_value AFTER INSERT ON "source;table" BEGIN
      INSERT INTO [output;table] VALUES ('BEGIN; it''s END; -- /*');
      INSERT INTO [output;table] VALUES (
        CASE WHEN NEW.value = 'a;b' THEN CASE WHEN 1 THEN 'END;' END ELSE 'other;' END);
    END;
    INSERT INTO "source;table" VALUES ('a;b');
    -- a trailing comment with ;
  `;
  const original = new DatabaseSync(":memory:");
  const split = new DatabaseSync(":memory:");
  try {
    original.exec(source);
    const statements = splitSql(source);
    expect(statements).toHaveLength(4);
    for (const sql of statements) split.exec(sql);
    expect(split.prepare(schemaQuery).all()).toEqual(original.prepare(schemaQuery).all());
    expect(split.prepare('SELECT * FROM [output;table]').all()).toEqual(
      original.prepare('SELECT * FROM [output;table]').all());
    expect(split.prepare('SELECT * FROM [output;table]').all().map(row => row['value']))
      .toEqual(["BEGIN; it's END; -- /*", "END;"]);
  } finally {
    original.close();
    split.close();
  }
});

it("preserves the full migration schema including revocation attribution triggers", () => {
  const original = new DatabaseSync(":memory:");
  const split = new DatabaseSync(":memory:");
  try {
    for (const migration of readMigrations()) {
      original.exec(migration);
      for (const statement of splitSql(migration)) split.exec(statement);
    }
    const schema = original.prepare(schemaQuery).all();
    expect(split.prepare(schemaQuery).all()).toEqual(schema);
    expect(schema).toEqual(expect.arrayContaining([
      expect.objectContaining({ type: 'table', name: 'permission_sets' }),
      expect.objectContaining({ type: 'table', name: 'delegation_actions' }),
      expect.objectContaining({ type: 'trigger', name: 'delegation_action_validate' }),
      expect.objectContaining({ type: 'trigger', name: 'delegation_action_apply' }),
      expect.objectContaining({ type: 'table', name: 'revocations' }),
      expect.objectContaining({ type: 'trigger', name: 'revocation_apply' }),
      expect.objectContaining({ type: 'trigger', name: 'revocation_basis' }),
      expect.objectContaining({ type: 'trigger', name: 'cli_login_sessions' }),
      expect.objectContaining({ type: 'trigger', name: 'cli_login_approved' }),
      expect.objectContaining({ type: 'trigger', name: 'cli_login_denied' }),
      expect.objectContaining({ type: 'trigger', name: 'cli_login_locked' }),
      expect.objectContaining({ type: 'trigger', name: 'cli_login_binding_immutable' }),
    ]));
  } finally {
    original.close();
    split.close();
  }
});

it("handles a final unterminated statement and ignores comment-only input", () => {
  expect(splitSql("SELECT 'a;b'")).toEqual(["SELECT 'a;b'"]);
  expect(splitSql("-- comment;\n /* comment; */")).toEqual([]);
  expect(() => splitSql("CREATE TRIGGER broken AFTER INSERT ON t BEGIN SELECT 1;"))
    .toThrow("Unterminated SQL trigger");
});
