-- Presentation requests already accepted by a verifier. Unrelated to CLI session nonces.
CREATE TABLE presentation_replays (
  audience TEXT NOT NULL,
  presenter_key_thumbprint TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (audience, presenter_key_thumbprint, nonce)
) STRICT, WITHOUT ROWID;
CREATE INDEX presentation_replays_expiry ON presentation_replays(expires_at);
-- Only records expiring at or before this bound may be deleted, and no request
-- expiring at or before it may be recorded. It never moves backwards.
CREATE TABLE presentation_replay_floor (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  expired_through INTEGER NOT NULL
) STRICT;
INSERT INTO presentation_replay_floor VALUES (1, 0);
-- Enforced here so that no writer can skip it. IGNORE inserts nothing, as for a duplicate.
CREATE TRIGGER presentation_replay_insert BEFORE INSERT ON presentation_replays
WHEN NOT EXISTS (SELECT 1 FROM presentation_replay_floor WHERE expired_through < NEW.expires_at) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER presentation_replay_delete BEFORE DELETE ON presentation_replays
WHEN NOT EXISTS (SELECT 1 FROM presentation_replay_floor WHERE expired_through >= OLD.expires_at) BEGIN
  SELECT RAISE(ABORT, 'presentation replay: still acceptable');
END;
CREATE TRIGGER presentation_replay_floor_monotonic BEFORE UPDATE ON presentation_replay_floor
WHEN NEW.expired_through < OLD.expired_through BEGIN
  SELECT RAISE(ABORT, 'presentation replay: floor moved backwards');
END;
