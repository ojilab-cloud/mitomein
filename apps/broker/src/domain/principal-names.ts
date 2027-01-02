import type { AuthenticatedSubject } from './authenticated-subject.js';
import type { Principal } from './delegation-assertion.js';

/** Canonical issuer identifiers configured at the DA. Local IDs are unique only within their
 * own namespace, so every namespace needs an issuer of its own. */
export interface PrincipalIssuers {
  /** Names the immutable local IDs of delegators. */
  readonly delegators: string;
  /** Names the principals of each authentication method. */
  readonly delegatees: ReadonlyMap<string, string>;
}

/** Names for signing. null when the applicant's method has no configured issuer. */
export function principalNames({ delegators, delegatees }: PrincipalIssuers) {
  const issuers = [delegators, ...delegatees.values()];
  if (new Set(issuers).size !== issuers.length || !issuers.every(i => i !== '' && i.isWellFormed())) {
    throw new Error('Invalid principal issuers');
  }
  return ({ delegator, principal, binding }: AuthenticatedSubject): { readonly delegator: Principal; readonly delegatee: Principal } | null => {
    const issuer = delegatees.get(binding.method);
    return issuer === undefined ? null
      : { delegator: { issuer: delegators, subject: delegator }, delegatee: { issuer, subject: principal } };
  };
}
