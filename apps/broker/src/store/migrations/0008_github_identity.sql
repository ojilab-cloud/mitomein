-- Identity observations do not confer delegation or issuance authority.
CREATE TABLE github_accounts (
  human_id TEXT PRIMARY KEY REFERENCES humans(id),
  expected_github_user_id INTEGER NOT NULL UNIQUE CHECK (expected_github_user_id > 0 AND expected_github_user_id <= 9007199254740991),
  linked_github_user_id INTEGER,
  linked_login TEXT,
  linked_at INTEGER,
  CHECK ((linked_github_user_id IS NULL AND linked_login IS NULL AND linked_at IS NULL) OR
    (linked_github_user_id IS NOT NULL AND linked_github_user_id = expected_github_user_id AND linked_login IS NOT NULL AND linked_at IS NOT NULL))
) STRICT;
CREATE TRIGGER github_account_expected_immutable BEFORE UPDATE ON github_accounts
WHEN NEW.human_id IS NOT OLD.human_id OR
  (OLD.linked_github_user_id IS NOT NULL AND NEW.expected_github_user_id IS NOT OLD.expected_github_user_id)
BEGIN SELECT RAISE(ABORT, 'linked identity cannot be rebound'); END;
CREATE TABLE github_link_attempts (
  state_hash TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  code_verifier TEXT,
  browser_binding_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  outcome TEXT CHECK (outcome IN ('linked', 'unregistered', 'mismatch', 'failed')),
  observed_github_user_id INTEGER,
  token_revocation TEXT CHECK (token_revocation IN ('revoked', 'unknown')),
  CHECK ((consumed_at IS NULL AND code_verifier IS NOT NULL AND outcome IS NULL) OR
    (consumed_at IS NOT NULL AND code_verifier IS NULL))
) STRICT;
CREATE TRIGGER github_link_immutable BEFORE UPDATE ON github_link_attempts
WHEN NEW.state_hash IS NOT OLD.state_hash OR NEW.human_id IS NOT OLD.human_id
  OR NEW.human_session_id IS NOT OLD.human_session_id OR NEW.browser_binding_hash IS NOT OLD.browser_binding_hash
  OR NEW.expires_at IS NOT OLD.expires_at
  OR (NEW.code_verifier IS NOT OLD.code_verifier AND NOT (OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND NEW.code_verifier IS NULL))
  OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS NOT OLD.consumed_at)
  OR (OLD.outcome IS NOT NULL AND NEW.outcome IS NOT OLD.outcome)
BEGIN SELECT RAISE(ABORT, 'link attempt cannot be rebound or reused'); END;
CREATE TRIGGER github_identity_linked AFTER UPDATE OF linked_at ON github_accounts
WHEN NEW.linked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.human_id, 'github_identity_linked', NEW.linked_at);
END;
CREATE TRIGGER github_identity_rejected AFTER UPDATE OF outcome ON github_link_attempts
WHEN NEW.outcome IN ('unregistered', 'mismatch') AND OLD.outcome IS NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.human_id, 'github_identity_rejected', NEW.consumed_at);
END;
