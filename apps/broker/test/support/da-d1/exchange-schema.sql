CREATE TABLE da_exchange_nonces (nonce TEXT PRIMARY KEY, audience TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE da_exchange_claims (issuer TEXT NOT NULL, delegation_id TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE, claimed_at INTEGER NOT NULL, PRIMARY KEY (issuer, delegation_id));
CREATE TRIGGER da_exchange_nonces_no_update BEFORE UPDATE ON da_exchange_nonces BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER da_exchange_nonces_no_delete BEFORE DELETE ON da_exchange_nonces BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER da_exchange_claims_no_update BEFORE UPDATE ON da_exchange_claims BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER da_exchange_claims_no_delete BEFORE DELETE ON da_exchange_claims BEGIN SELECT RAISE(ABORT, 'immutable'); END;
