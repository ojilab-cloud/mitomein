export type WithheldReason = 'scope-mismatch' | 'expiry-out-of-range' | 'basis-changed';
export type RevocationResult = 'confirmed' | 'failed' | 'unknown';

/** What the Provider issued, as described by its own response and never by the request. */
export interface IssuedCredential<C> {
  readonly status: 'issued';
  readonly credential: C;
  /** Unix seconds. */
  readonly expiresAt: number;
  /** Whether the response shows exactly the authorized scope. */
  readonly scopeMatches: () => boolean;
  readonly revoke: () => Promise<RevocationResult>;
}
/** `failed` only when the Provider certainly issued nothing; whenever it may have, `unknown`. */
export type IssueResult<C> = IssuedCredential<C> | { readonly status: 'failed' | 'unknown' };
/** Something could not be checked or recorded, so the records may be behind. Whatever was
 * issued was not handed over; `revocation` is null when no credential was received. */
export interface Unconfirmed { readonly status: 'unconfirmed'; readonly revocation: RevocationResult | null }
export type DeliveryResult<T> =
  | { readonly status: 'delivered'; readonly value: T }
  | { readonly status: 'withheld'; readonly reason: WithheldReason; readonly revocation: RevocationResult }
  | Unconfirmed;

/** Records of issuances, which `BrokerStore` keeps. Each returns false when nothing changed.
 * None receives the credential. */
export interface IssuanceRecords {
  recordProviderResult(id: string, result: IssueResult<unknown>['status'], expiresAt: number | null, now: number): Promise<boolean>;
  /** In one step with the record, confirms the basis, integration and recipient as they are now.
   * False forbids handing over. True is not evidence of receipt. */
  deliver(id: string, recipient: string, now: number): Promise<boolean>;
  withhold(id: string, reason: WithheldReason, now: number): Promise<boolean>;
  recordRevocation(id: string, result: 'requested' | RevocationResult, actor: 'broker', now: number, sessionId: null): Promise<boolean>;
}

/** One issuance that the caller has already claimed durably for one authenticated request. */
export interface ClaimedIssuance {
  readonly id: string;
  /** The authenticated recipient, never a name taken from the request alone. */
  readonly recipient: string;
  readonly records: IssuanceRecords;
  /** Unix seconds. Throws when the time cannot be trusted. */
  readonly now: () => number;
  /** Whether the proofs and conditions behind the request are acceptable at this moment. */
  readonly stillAuthorized: () => boolean;
}

/** Calls `issue` at most once and records the result. Never repeat it for the same claim: a lost
 * response is `unknown`, because the Provider may have issued. `issue` sets its own deadline. */
export async function issueCredential<C>(issuance: ClaimedIssuance, issue: () => Promise<IssueResult<C>>): Promise<IssueResult<C> | Unconfirmed> {
  const { id, records, now, stillAuthorized } = issuance;
  // Claiming took time, so the proofs may have expired since they were accepted.
  let result: IssueResult<C> = { status: 'failed' };
  try {
    if (stillAuthorized()) {
      result = { status: 'unknown' };
      result = await issue();
    }
  } catch { /* The status already tells whether the Provider was asked. */ }
  const issued = result.status === 'issued' ? result : null;
  try {
    if (await records.recordProviderResult(id, result.status, issued ? issued.expiresAt : null, now())) return result;
  } catch { /* Without a record, delivery could not be traced. */ }
  return { status: 'unconfirmed', revocation: issued && (await revokeUndelivered(issuance, issued)).revocation };
}

/** Passes the credential to `handOver` only after every check; otherwise requests its revocation.
 * `notAfter` is the latest expiry to accept, fixed before issuing. `handOver` must use the
 * channel of the authenticated request.
 * docs/contracts/credentials/index.html#verified-delivery */
export async function deliverCredential<C, T>(issuance: ClaimedIssuance, issued: IssuedCredential<C>, notAfter: number,
  handOver: (credential: C) => T | Promise<T>): Promise<DeliveryResult<T>> {
  const { id, recipient, records, now, stillAuthorized } = issuance;
  let reason: WithheldReason | undefined;
  try {
    const at = now();
    if (!issued.scopeMatches()) reason = 'scope-mismatch';
    else if (!(issued.expiresAt > at && issued.expiresAt <= notAfter)) reason = 'expiry-out-of-range';
    else if (!stillAuthorized() || !await records.deliver(id, recipient, at)) reason = 'basis-changed';
    else return { status: 'delivered', value: await handOver(issued.credential) };
    await records.withhold(id, reason, at);
  } catch { reason = undefined; /* Errors may carry Provider details, and none permits delivery. */ }
  const { revocation, recorded } = await revokeUndelivered(issuance, issued);
  return reason && recorded ? { status: 'withheld', reason, revocation } : { status: 'unconfirmed', revocation };
}

/** Attempts revocation even when nothing can be recorded. */
async function revokeUndelivered({ id, records, now }: ClaimedIssuance, { revoke }: IssuedCredential<unknown>) {
  const record = async (result: 'requested' | RevocationResult): Promise<boolean> => {
    try { return await records.recordRevocation(id, result, 'broker', now(), null); } catch { return false; }
  };
  await record('requested');
  let revocation: RevocationResult = 'unknown';
  try { revocation = await revoke(); } catch { /* It may or may not have been revoked. */ }
  return { revocation, recorded: await record(revocation) };
}
