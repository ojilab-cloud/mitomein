-- Freeze both durations with the owner's approval, without changing existing sessions.
ALTER TABLE cli_logins ADD COLUMN approved_cli_lifetime_seconds INTEGER
  CHECK (approved_cli_lifetime_seconds IS NULL OR approved_cli_lifetime_seconds > 0);
ALTER TABLE cli_logins ADD COLUMN approved_workload_lifetime_seconds INTEGER
  CHECK (approved_workload_lifetime_seconds IS NULL OR approved_workload_lifetime_seconds > 0);

CREATE TRIGGER cli_login_duration_immutable BEFORE UPDATE ON cli_logins
WHEN (OLD.approved_at IS NOT NULL AND (
    NEW.approved_cli_lifetime_seconds IS NOT OLD.approved_cli_lifetime_seconds
    OR NEW.approved_workload_lifetime_seconds IS NOT OLD.approved_workload_lifetime_seconds))
  OR ((NEW.approved_cli_lifetime_seconds IS NULL) != (NEW.approved_workload_lifetime_seconds IS NULL))
  OR (NEW.approved_cli_lifetime_seconds IS NOT NULL AND NEW.approved_at IS NULL)
  OR NEW.approved_workload_lifetime_seconds > NEW.approved_cli_lifetime_seconds
  OR (OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL
    AND NEW.approved_cli_lifetime_seconds IS NOT NULL
    AND (NEW.session_expires_at IS NOT NEW.consumed_at + NEW.approved_cli_lifetime_seconds
      OR NEW.workload_expires_at IS NOT NEW.consumed_at + NEW.approved_workload_lifetime_seconds))
BEGIN SELECT RAISE(ABORT, 'CLI login approval duration is immutable'); END;
