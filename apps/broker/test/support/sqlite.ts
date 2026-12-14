import { DatabaseSync } from "node:sqlite";
import type { StoreDatabase, StoreStatement } from "../../src/store/index.js";
import { readMigrations } from "./migrations.js";

export function migratedSqlite(): DatabaseSync {
  const database = new DatabaseSync(":memory:");
  try {
    // Execute the original SQL independently of the D1 statement splitter.
    for (const migration of readMigrations()) database.exec(migration);
    return database;
  } catch (error) {
    database.close();
    throw error;
  }
}

export interface SqliteHooks {
  beforeAll?: (sql: string) => void;
  afterAll?: (sql: string) => void;
}

export function sqliteAdapter(database: DatabaseSync, hooks: SqliteHooks = {}): StoreDatabase {
  return {
    prepare(sql): StoreStatement {
      let bindings: (string | number | null)[] = [];
      return {
        bind(...values) { bindings = values; return this; },
        async all<T>() {
          hooks.beforeAll?.(sql);
          const results = database.prepare(sql).all(...bindings) as T[];
          hooks.afterAll?.(sql);
          return { results };
        },
      };
    },
  };
}
