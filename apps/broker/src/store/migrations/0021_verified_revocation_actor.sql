-- Who reports a revocation: the Broker asked the Provider itself, or the recipient says it did.
-- Additive only. Every event recorded before this column came from the Broker.
ALTER TABLE verified_issuance_events ADD COLUMN actor TEXT NOT NULL DEFAULT 'broker'
  CHECK (actor = 'broker' OR (actor = 'recipient' AND step IN ('revocation_request', 'revocation_result')));
