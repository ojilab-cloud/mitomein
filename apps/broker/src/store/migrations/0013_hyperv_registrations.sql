-- Registration establishes identity, never delegation or VM permission.
CREATE TABLE hyperv_hosts (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  public_key TEXT NOT NULL CHECK (length(public_key) = 87),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  revoked_at INTEGER CHECK (revoked_at >= created_at)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX hyperv_host_current_key ON hyperv_hosts(public_key) WHERE revoked_at IS NULL;
CREATE TABLE hyperv_guests (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hyperv_hosts(id),
  vm_id TEXT NOT NULL CHECK (length(vm_id) > 0),
  os_user TEXT NOT NULL CHECK (length(os_user) > 0),
  workload TEXT NOT NULL CHECK (length(workload) > 0),
  public_jwk TEXT NOT NULL CHECK (json_valid(public_jwk)),
  thumbprint TEXT NOT NULL CHECK (length(thumbprint) = 43),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  revoked_at INTEGER CHECK (revoked_at >= created_at)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX hyperv_guest_current_workload ON hyperv_guests(host_id, workload) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX hyperv_guest_current_key ON hyperv_guests(host_id, thumbprint) WHERE revoked_at IS NULL;
-- REPLACE can silently delete conflicts without firing DELETE triggers. Exclude
-- implicit rowid collisions and guard every primary and partial unique key.
CREATE TRIGGER hyperv_host_insert BEFORE INSERT ON hyperv_hosts BEGIN
  SELECT RAISE(ABORT, 'hyperv: existing host') WHERE EXISTS (
    SELECT 1 FROM hyperv_hosts WHERE id = NEW.id
      OR (NEW.revoked_at IS NULL AND revoked_at IS NULL AND public_key = NEW.public_key)
  );
END;
CREATE TRIGGER hyperv_guest_insert BEFORE INSERT ON hyperv_guests BEGIN
  SELECT RAISE(ABORT, 'hyperv: existing guest') WHERE EXISTS (
    SELECT 1 FROM hyperv_guests WHERE id = NEW.id
      OR (NEW.revoked_at IS NULL AND revoked_at IS NULL AND host_id = NEW.host_id
          AND (workload = NEW.workload OR thumbprint = NEW.thumbprint))
  );
  SELECT RAISE(ABORT, 'hyperv: inactive parent') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_hosts WHERE id = NEW.host_id AND revoked_at IS NULL AND created_at <= NEW.created_at
  );
END;
CREATE TRIGGER hyperv_host_immutable BEFORE UPDATE ON hyperv_hosts BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable registration') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.public_key IS NOT OLD.public_key
    OR NEW.created_at IS NOT OLD.created_at OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL;
END;
CREATE TRIGGER hyperv_guest_immutable BEFORE UPDATE ON hyperv_guests BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable registration') WHERE
    NEW.id IS NOT OLD.id OR NEW.host_id IS NOT OLD.host_id OR NEW.vm_id IS NOT OLD.vm_id
    OR NEW.os_user IS NOT OLD.os_user OR NEW.workload IS NOT OLD.workload
    OR NEW.public_jwk IS NOT OLD.public_jwk OR NEW.thumbprint IS NOT OLD.thumbprint
    OR NEW.created_at IS NOT OLD.created_at OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL;
END;
CREATE TRIGGER hyperv_host_no_delete BEFORE DELETE ON hyperv_hosts BEGIN
  SELECT RAISE(ABORT, 'hyperv: registration IDs cannot be reused');
END;
CREATE TRIGGER hyperv_guest_no_delete BEFORE DELETE ON hyperv_guests BEGIN
  SELECT RAISE(ABORT, 'hyperv: registration IDs cannot be reused');
END;
