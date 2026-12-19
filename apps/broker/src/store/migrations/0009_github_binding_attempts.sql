-- Each operation obtains fresh GitHub membership evidence; no user token is retained.
CREATE TABLE github_binding_attempts (
  id TEXT PRIMARY KEY CHECK (length(id) = 43),
  state_hash TEXT NOT NULL UNIQUE,
  operation TEXT NOT NULL CHECK (operation IN ('bind', 'unbind')),
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  installation_id INTEGER NOT NULL CHECK (installation_id > 0),
  organization_id INTEGER NOT NULL CHECK (organization_id > 0),
  binding_id TEXT REFERENCES github_installation_bindings(id),
  code_verifier TEXT,
  browser_binding_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  outcome TEXT CHECK (outcome IN ('bound', 'unbound', 'identity-mismatch', 'not-admin', 'installation-unavailable', 'conflict', 'failed')),
  observed_github_user_id INTEGER,
  observed_role TEXT,
  token_revocation TEXT CHECK (token_revocation IN ('revoked', 'unknown')),
  CHECK ((operation = 'bind' AND binding_id IS NULL) OR (operation = 'unbind' AND binding_id IS NOT NULL)),
  CHECK ((consumed_at IS NULL AND code_verifier IS NOT NULL AND outcome IS NULL) OR
    (consumed_at IS NOT NULL AND code_verifier IS NULL))
) STRICT;
CREATE TRIGGER github_binding_attempt_insert BEFORE INSERT ON github_binding_attempts
WHEN NEW.consumed_at IS NOT NULL OR NEW.outcome IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'attempt must start pending'); END;
CREATE TRIGGER github_binding_attempt_immutable BEFORE UPDATE ON github_binding_attempts
WHEN NEW.id IS NOT OLD.id OR NEW.state_hash IS NOT OLD.state_hash OR NEW.operation IS NOT OLD.operation
  OR NEW.human_id IS NOT OLD.human_id OR NEW.human_session_id IS NOT OLD.human_session_id
  OR NEW.installation_id IS NOT OLD.installation_id OR NEW.organization_id IS NOT OLD.organization_id
  OR NEW.binding_id IS NOT OLD.binding_id OR NEW.browser_binding_hash IS NOT OLD.browser_binding_hash
  OR NEW.expires_at IS NOT OLD.expires_at
  OR (NEW.code_verifier IS NOT OLD.code_verifier AND NOT (OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND NEW.code_verifier IS NULL))
  OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS NOT OLD.consumed_at)
  OR OLD.outcome IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'binding attempt cannot be rebound or reused'); END;
-- Completion and its Human decision are one SQLite statement/transaction, including on D1.
CREATE TRIGGER github_binding_attempt_bound AFTER UPDATE OF outcome ON github_binding_attempts
WHEN NEW.outcome = 'bound' AND OLD.outcome IS NULL BEGIN
  SELECT RAISE(ABORT, 'wrong operation') WHERE NEW.operation <> 'bind';
  INSERT INTO github_installation_bindings
    (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
    VALUES (NEW.id, NEW.installation_id, NEW.organization_id, NEW.human_id,
      'github-binding-attempt:' || NEW.id, NEW.consumed_at);
END;
CREATE TRIGGER github_binding_attempt_unbound AFTER UPDATE OF outcome ON github_binding_attempts
WHEN NEW.outcome = 'unbound' AND OLD.outcome IS NULL BEGIN
  SELECT RAISE(ABORT, 'binding changed') WHERE NEW.operation <> 'unbind' OR NOT EXISTS (
    SELECT 1 FROM github_installation_bindings WHERE id = NEW.binding_id
      AND installation_id = NEW.installation_id AND organization_id = NEW.organization_id AND unbound_at IS NULL);
  UPDATE github_installation_bindings SET unbound_by = NEW.human_id, unbound_at = NEW.consumed_at
    WHERE id = NEW.binding_id;
END;
CREATE TRIGGER github_binding_rejected AFTER UPDATE OF outcome ON github_binding_attempts
WHEN NEW.outcome IN ('identity-mismatch', 'not-admin') AND OLD.outcome IS NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'github_binding_rejected', NEW.consumed_at);
END;
