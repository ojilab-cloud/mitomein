-- Observations are not authority. There is deliberately no Repository table.
CREATE TABLE github_installations (
  installation_id INTEGER PRIMARY KEY CHECK (installation_id > 0),
  account_id INTEGER NOT NULL CHECK (account_id > 0),
  account_login TEXT NOT NULL CHECK (length(account_login) > 0),
  account_type TEXT NOT NULL CHECK (account_type IN ('Organization', 'User')),
  repository_selection TEXT NOT NULL CHECK (repository_selection IN ('all', 'selected')),
  permissions TEXT NOT NULL CHECK (json_valid(permissions) AND json_type(permissions) = 'object'),
  suspended_at INTEGER,
  removed_at INTEGER,
  observed_at INTEGER NOT NULL
) STRICT;

-- Human decisions may precede detection; do not reference github_installations.
CREATE TABLE github_installation_bindings (
  id TEXT PRIMARY KEY NOT NULL,
  installation_id INTEGER NOT NULL CHECK (installation_id > 0),
  organization_id INTEGER NOT NULL CHECK (organization_id > 0),
  bound_by TEXT NOT NULL REFERENCES humans(id),
  authority_reference TEXT NOT NULL CHECK (length(authority_reference) > 0),
  bound_at INTEGER NOT NULL,
  unbound_by TEXT REFERENCES humans(id),
  unbound_at INTEGER,
  CHECK ((unbound_by IS NULL AND unbound_at IS NULL) OR
    (unbound_by IS NOT NULL AND unbound_at IS NOT NULL AND unbound_at >= bound_at))
) STRICT;
CREATE UNIQUE INDEX github_binding_live_installation
  ON github_installation_bindings (installation_id) WHERE unbound_at IS NULL;
CREATE UNIQUE INDEX github_binding_live_organization
  ON github_installation_bindings (organization_id) WHERE unbound_at IS NULL;
CREATE TRIGGER github_binding_insert BEFORE INSERT ON github_installation_bindings BEGIN
  SELECT RAISE(ABORT, 'binding must start bound')
    WHERE NEW.unbound_by IS NOT NULL OR NEW.unbound_at IS NOT NULL;
  -- Also reject INSERT OR REPLACE, which otherwise bypasses immutable history.
  SELECT RAISE(ABORT, 'binding already exists') WHERE EXISTS (
    SELECT 1 FROM github_installation_bindings WHERE id = NEW.id OR
      (unbound_at IS NULL AND
        (installation_id = NEW.installation_id OR organization_id = NEW.organization_id))
  );
END;
CREATE TRIGGER github_binding_immutable BEFORE UPDATE ON github_installation_bindings
WHEN NEW.id IS NOT OLD.id OR NEW.installation_id IS NOT OLD.installation_id
  OR NEW.organization_id IS NOT OLD.organization_id OR NEW.bound_by IS NOT OLD.bound_by
  OR NEW.authority_reference IS NOT OLD.authority_reference OR NEW.bound_at IS NOT OLD.bound_at
  OR OLD.unbound_at IS NOT NULL OR NEW.unbound_at IS NULL OR NEW.unbound_by IS NULL
BEGIN SELECT RAISE(ABORT, 'binding is immutable except for one unbind'); END;
CREATE TRIGGER github_binding_no_delete BEFORE DELETE ON github_installation_bindings BEGIN
  SELECT RAISE(ABORT, 'binding cannot be deleted');
END;
CREATE TRIGGER github_binding_audit_insert AFTER INSERT ON github_installation_bindings BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'github_installation_bound', NEW.bound_at);
END;
CREATE TRIGGER github_binding_audit_unbind AFTER UPDATE ON github_installation_bindings BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'github_installation_unbound', NEW.unbound_at);
END;
