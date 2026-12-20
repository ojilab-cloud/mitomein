-- A Human's identity unlink decision, its application and audit are atomic.
CREATE TABLE github_identity_unlinks (
  id INTEGER PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  github_user_id INTEGER NOT NULL CHECK (github_user_id > 0 AND github_user_id <= 9007199254740991),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  unlinked_at INTEGER NOT NULL CHECK (unlinked_at >= 0)
) STRICT;
CREATE TRIGGER github_identity_unlink_validate BEFORE INSERT ON github_identity_unlinks BEGIN
  SELECT RAISE(ABORT, 'identity unlink is immutable') WHERE EXISTS (
    SELECT 1 FROM github_identity_unlinks WHERE id = NEW.id);
  SELECT RAISE(ABORT, 'unlink requires own active console session') WHERE NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > NEW.unlinked_at);
  SELECT RAISE(ABORT, 'identity is not linked') WHERE NOT EXISTS (
    SELECT 1 FROM github_accounts WHERE human_id = NEW.human_id
      AND linked_github_user_id = NEW.github_user_id AND linked_at IS NOT NULL);
END;
CREATE TRIGGER github_identity_unlink_apply AFTER INSERT ON github_identity_unlinks BEGIN
  UPDATE github_accounts SET linked_github_user_id = NULL, linked_login = NULL, linked_at = NULL
    WHERE human_id = NEW.human_id;
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.human_id, 'github_identity_unlinked', NEW.unlinked_at);
END;
CREATE TRIGGER github_identity_unlink_immutable BEFORE UPDATE ON github_identity_unlinks
BEGIN SELECT RAISE(ABORT, 'identity unlink is immutable'); END;
CREATE TRIGGER github_identity_unlink_no_delete BEFORE DELETE ON github_identity_unlinks
BEGIN SELECT RAISE(ABORT, 'identity unlink is immutable'); END;
