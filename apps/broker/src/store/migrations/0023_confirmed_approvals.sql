-- Publish the exact scope of a Console approval to the verifier at the same
-- commit as the delegation. Neither the assertion nor a Permit can attest to it.
-- Withdrawal stops new delegations; it does not change the historical decision.
CREATE TABLE confirmed_approvals (
  delegation_id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  delegator TEXT NOT NULL,
  delegatee TEXT NOT NULL,
  audience TEXT NOT NULL,
  presenter_key TEXT NOT NULL,
  request TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER publish_confirmed_approval AFTER INSERT ON assertion_delegations
WHEN NEW.approval_id IS NOT NULL BEGIN
  INSERT INTO confirmed_approvals
  SELECT NEW.id, NEW.issuer, NEW.delegator, NEW.delegatee, a.audience, a.key_thumbprint,
    json_extract(a.requests, '$[' || NEW.request_index || ']'), NEW.issued_at, NEW.expires_at
  FROM assertion_decisions c JOIN assertion_applications a ON a.id = c.application_id
  WHERE c.application_id = NEW.approval_id AND a.id = NEW.application_id AND c.outcome = 'approved';
END;
