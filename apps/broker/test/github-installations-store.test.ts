import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { GitHubInstallationStore, type GitHubInstallationObservation } from '../src/store/github-installations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec("INSERT INTO humans VALUES ('human', 'issuer', 'subject'), ('other', 'issuer', 'other')");
  return { db, store: new GitHubInstallationStore(sqliteAdapter(db)) };
}
function bind(db: DatabaseSync, id = 'binding', installationId = 10, organizationId = 20) {
  db.prepare(`INSERT INTO github_installation_bindings
    (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
    VALUES (?, ?, ?, 'human', 'operator-decision', 1)`).run(id, installationId, organizationId);
}
const observation: GitHubInstallationObservation = {
  installationId: 10, accountId: 20, accountLogin: 'example', accountType: 'Organization',
  repositorySelection: 'selected', permissions: { metadata: 'read', contents: 'write' },
  suspendedAt: null, observedAt: 10,
};
function detected(db: DatabaseSync, id = 10) {
  return db.prepare('SELECT * FROM github_installations WHERE installation_id = ?').get(id);
}
function audit(db: DatabaseSync) {
  return db.prepare('SELECT entity_id, event, occurred_at FROM audit_events ORDER BY id').all();
}

describe('GitHub installation persistence with real migrations', () => {
  it('normalizes observations without creating a binding or an audit decision', async () => {
    const { db, store } = fixture();
    expect(await store.observe(observation)).toBe(true);
    expect(detected(db)).toMatchObject({ permissions: '{"contents":"write","metadata":"read"}', removed_at: null });
    expect(await store.findBinding(10, 20)).toBeNull();
    expect(audit(db)).toEqual([]);
    expect(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%repositor%'").all()).toEqual([]);
  });

  it('never revives a suspended observation with an older active observation, in either completion order', async () => {
    for (const reversed of [false, true]) {
      const { db, store } = fixture();
      const suspended = { ...observation, observedAt: 30, suspendedAt: 25, accountLogin: 'renamed' };
      for (const value of reversed ? [suspended, observation] : [observation, suspended]) await store.observe(value);
      expect(detected(db)).toMatchObject({ observed_at: 30, suspended_at: 25, account_login: 'renamed' });
      expect(await store.observe(observation)).toBe(false);
      expect(await store.observe({ ...suspended })).toBe(true);
      expect(await store.observe({ ...observation, observedAt: 40 })).toBe(true);
      expect(detected(db)).toMatchObject({ observed_at: 40, suspended_at: null });
    }
  });

  it('guards removals against old reads and allows only a newer successful read to restore detection', async () => {
    const { db, store } = fixture();
    await store.observe(observation);
    expect(await store.markRemoved(10, 9)).toBe(false);
    expect(await store.markRemoved(999, 20)).toBe(false);
    expect(await store.markRemoved(10, 20)).toBe(true);
    expect(await store.observe(observation)).toBe(false);
    expect(detected(db)).toMatchObject({ observed_at: 20, removed_at: 20 });
    expect(await store.observe({ ...observation, observedAt: 30 })).toBe(true);
    expect(detected(db)).toMatchObject({ observed_at: 30, removed_at: null });
    expect(await store.markRemoved(10, 20)).toBe(false);
  });

  it('marks missing rows only from a complete newer listing, including an empty listing', async () => {
    const { db, store } = fixture();
    await store.observe(observation);
    await store.observe({ ...observation, installationId: 11 });
    await store.observe({ ...observation, installationId: 12, observedAt: 40 });
    expect(await store.markMissingRemoved([10], 20)).toBe(1);
    expect(detected(db, 10)).toMatchObject({ removed_at: null });
    expect(detected(db, 11)).toMatchObject({ removed_at: 20, observed_at: 20 });
    expect(detected(db, 12)).toMatchObject({ removed_at: null });
    expect(await store.markMissingRemoved([], 50)).toBe(3);
  });

  it('supports explicit binding before detection and requires both installation and organization IDs', async () => {
    const { db, store } = fixture();
    bind(db);
    expect(await store.findBinding(10, 20)).toEqual({ id: 'binding', installationId: 10,
      organizationId: 20, boundBy: 'human', authorityReference: 'operator-decision', boundAt: 1 });
    expect(await store.findBinding(11, 20)).toBeNull();
    expect(await store.findBinding(10, 21)).toBeNull();
    expect(detected(db)).toBeUndefined();
    expect(audit(db)).toEqual([{ entity_id: 'binding', event: 'github_installation_bound', occurred_at: 1 }]);
  });

  it('enforces live uniqueness and permits an explicit replacement only after unbinding', async () => {
    const { db, store } = fixture();
    bind(db);
    expect(() => bind(db, 'same-installation', 10, 21)).toThrow();
    expect(() => bind(db, 'same-org', 11, 20)).toThrow();
    expect(await store.unbind('binding', 'other', 2)).toBe(true);
    bind(db, 'reinstalled', 11, 20);
    expect(await store.findBinding(10, 20)).toBeNull();
    expect(await store.findBinding(11, 20)).toMatchObject({ id: 'reinstalled' });
    await store.observe(observation);
    await store.markRemoved(10, 20);
    await store.observe({ ...observation, observedAt: 30 });
    expect(await store.findBinding(10, 20)).toBeNull();
    expect(await store.findBinding(11, 20)).toMatchObject({ id: 'reinstalled' });
  });

  it('retains the binding through suspension and removal, but observations never undo an explicit unbind', async () => {
    const { db, store } = fixture();
    bind(db);
    await store.observe({ ...observation, suspendedAt: 5 });
    await store.markRemoved(10, 20);
    expect(await store.findBinding(10, 20)).not.toBeNull();
    expect(await store.unbind('binding', 'other', 21)).toBe(true);
    expect(await store.unbind('binding', 'human', 22)).toBe(false);
    await store.observe(observation); // A delayed active event cannot restore trust.
    await store.observe({ ...observation, observedAt: 30 });
    expect(await store.findBinding(10, 20)).toBeNull();
    expect(audit(db)).toEqual([
      { entity_id: 'binding', event: 'github_installation_bound', occurred_at: 1 },
      { entity_id: 'binding', event: 'github_installation_unbound', occurred_at: 21 },
    ]);
  });

  it('rejects rewriting or deleting decision history, including SQL replacement', async () => {
    const { db, store } = fixture();
    bind(db);
    for (const assignment of ["id = 'changed'", 'installation_id = 11', 'organization_id = 21',
      "bound_by = 'other'", "authority_reference = 'changed'", 'bound_at = 2',
      "unbound_by = 'other'", 'unbound_at = 2']) {
      expect(() => db.exec(`UPDATE github_installation_bindings SET ${assignment}`)).toThrow();
    }
    expect(() => db.exec('DELETE FROM github_installation_bindings')).toThrow();
    expect(() => db.exec(`INSERT OR REPLACE INTO github_installation_bindings
      VALUES ('binding', 10, 20, 'other', 'replacement', 2, NULL, NULL)`)).toThrow();
    expect(() => db.exec(`INSERT OR REPLACE INTO github_installation_bindings
      VALUES ('replacement', 10, 20, 'other', 'replacement', 2, NULL, NULL)`)).toThrow();
    expect(() => db.exec(`INSERT INTO github_installation_bindings
      VALUES ('past', 11, 21, 'human', 'past', 1, 'other', 2)`)).toThrow();
    expect(await store.unbind('binding', 'other', 2)).toBe(true);
    expect(() => db.exec('UPDATE github_installation_bindings SET unbound_by = NULL, unbound_at = NULL')).toThrow();
    expect(() => db.exec('UPDATE github_installation_bindings SET unbound_at = 3')).toThrow();
    expect(() => bind(db)).toThrow();
  });

  it('requires real Human actors and rolls back both binding operations when audit fails', async () => {
    const { db, store } = fixture();
    db.exec(`CREATE TRIGGER fail_binding_audit BEFORE INSERT ON audit_events BEGIN
      SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    expect(() => bind(db)).toThrow('audit unavailable');
    expect(await store.findBinding(10, 20)).toBeNull();
    db.exec('DROP TRIGGER fail_binding_audit');
    bind(db);
    await expect(store.unbind('binding', 'missing', 2)).rejects.toThrow();
    await expect(store.unbind('binding', 'other', 0)).rejects.toThrow();
    db.exec(`CREATE TRIGGER fail_binding_audit BEFORE INSERT ON audit_events BEGIN
      SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    await expect(store.unbind('binding', 'other', 2)).rejects.toThrow('audit unavailable');
    expect(await store.findBinding(10, 20)).not.toBeNull();
    expect(audit(db)).toHaveLength(1);
  });
});
