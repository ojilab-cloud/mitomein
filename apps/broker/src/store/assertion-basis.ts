import { base64urlEncode } from '@mitomein/base64url';
import type { AuthenticatedSubject } from '../domain/authenticated-subject.js';
import type { Permission } from '../domain/delegation-assertion.js';
import type { AdoptedPolicy, Application } from '../domain/delegation-candidate.js';
import { adoptPolicies, type ApprovalRequired } from '../domain/policy-adoption.js';
import { cliCondition, type PolicyCondition } from '../domain/policy.js';
import { canonicalJson } from '../domain/request-content.js';
import type { StoreDatabase } from './index.js';

/** An authenticated Console session of the delegator. Its validity is rechecked in D1. */
export interface ConsoleActor { readonly humanId: string; readonly sessionId: string }

export type PolicyDraft = Pick<AdoptedPolicy<PolicyCondition>, 'condition' | 'audiences' | 'permissions' | 'conditions' | 'rule' | 'validUntil'>;

export type Receipt =
  /** `id` is internal; the application itself keeps the identifier the applicant chose. */
  | { readonly status: 'received'; readonly id: string; readonly application: Application;
    /** Adopted at first receipt for each request in order; null where nothing supported it. */
    readonly policyIds: readonly (string | null)[] }
  /** The identifier is already bound to another key, deadline, content or intent. */
  | { readonly status: 'conflict' }
  /** Nothing was recorded, or the registration is no longer current. */
  | { readonly status: 'refused' };

/** Who acted, by Console session, and when. */
export interface Act { readonly sessionId: string; readonly at: number }

/** History included: `policy.active` is false once withdrawn, while expiry is left to the reader. */
export interface PolicyRecord { readonly policy: AdoptedPolicy<PolicyCondition>; readonly confirmed: Act; readonly withdrawn: Act | null }

/** Where a page of the history ended. */
export interface Position { readonly at: number; readonly id: string }

/** One application as recorded. Its state follows from these facts and the current time. */
export interface ApplicationReview extends Omit<Extract<Receipt, { status: 'received' }>, 'status'> {
  /** Self-reported and unverified. */
  readonly intent: string | null;
  readonly receivedAt: number;
  readonly decision: (Act & { readonly outcome: 'approved' | 'rejected'; readonly withdrawn: Act | null }) | null;
}

const HISTORY_PAGE = 100;
const OLDEST_FIRST = 'ORDER BY a.received_at, a.id';
const NEWEST_FIRST = `ORDER BY a.received_at DESC, a.id DESC LIMIT ${HISTORY_PAGE + 1}`;

interface ApplicationRow {
  id: string; method: string; principal: string; application_key: string; human_id: string; binding_id: string;
  key_thumbprint: string; audience: string; requests: string;
  policies: string; intent: string | null; received_at: number; expires_at: number;
}
interface ReviewRow extends ApplicationRow {
  valid_until: number | null; outcome: 'approved' | 'rejected' | null; decided_by: string; decided_at: number;
  withdrawn_by: string | null; withdrawn_at: number;
}
interface PolicyRow {
  id: string; human_id: string; human_session_id: string; withdrawn_by: string | null; withdrawn_at: number; condition: string; audiences: string; permissions: string; conditions: string;
  rule: PolicyDraft['rule']; created_at: number; expires_at: number | null;
}

/** Facts from which assertions will be issued, kept apart from the MVP's policies and grants.
 * Nothing here issues or signs. Callers supply trusted time in Unix seconds and verified values;
 * the triggers in 0017 order each write against revocation and withdrawal. */
export class AssertionBasisStore {
  constructor(private readonly db: StoreDatabase) {}

  /** `approvalRequired` is the management side's classification of a Permission. A Permit is
   * refused unless it is known to be false for every Permission. Throws when not confirmed. */
  async confirmPolicy(draft: PolicyDraft, actor: ConsoleActor, now: number,
    approvalRequired: ApprovalRequired): Promise<string> {
    if (draft.rule === 'Permit' && !draft.permissions.every(p => approvalRequired(p) === false)) {
      throw new Error('Permit is not allowed for these permissions');
    }
    const id = internalId();
    await this.db.prepare(`INSERT INTO assertion_policies
      (id, human_id, human_session_id, condition, audiences, permissions, conditions, rule, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(id, actor.humanId, actor.sessionId, canonicalJson(draft.condition), canonicalJson(draft.audiences),
        canonicalJson(draft.permissions), canonicalJson(draft.conditions), draft.rule, now, draft.validUntil).all();
    return id;
  }

  /** Throws when not recorded, including when the policy was already withdrawn. */
  async withdrawPolicy(id: string, actor: ConsoleActor, now: number): Promise<void> {
    await this.db.prepare('INSERT INTO assertion_policy_withdrawals (policy_id, human_session_id, withdrawn_at) VALUES (?, ?, ?)')
      .bind(id, actor.sessionId, now).all();
  }

  /** Policies of this delegator that are neither withdrawn nor expired. */
  async activePolicies(delegator: string, now: number): Promise<readonly AdoptedPolicy<PolicyCondition>[]> {
    return (await this.policies(delegator)).map(({ policy }) => policy)
      .filter(p => p.active && p.validFrom <= now && (p.validUntil === null || now < p.validUntil));
  }

  /** Every policy this delegator confirmed, including withdrawn and expired ones. */
  async policies(delegator: string): Promise<readonly PolicyRecord[]> {
    const { results } = await this.db.prepare(`SELECT p.*, w.human_session_id AS withdrawn_by, w.withdrawn_at
      FROM assertion_policies p LEFT JOIN assertion_policy_withdrawals w ON w.policy_id = p.id
      WHERE p.human_id = ? ORDER BY p.created_at, p.id`).bind(delegator).all<PolicyRow>();
    return results.map(row => ({ policy: { id: row.id, delegator: row.human_id, condition: JSON.parse(row.condition) as PolicyCondition,
      audiences: JSON.parse(row.audiences) as string[], permissions: JSON.parse(row.permissions) as Permission[],
      conditions: JSON.parse(row.conditions) as AdoptedPolicy<PolicyCondition>['conditions'],
      rule: row.rule, validFrom: row.created_at, validUntil: row.expires_at, active: row.withdrawn_by === null },
      confirmed: { sessionId: row.human_session_id, at: row.created_at }, withdrawn: act(row.withdrawn_by, row.withdrawn_at) }));
  }

  /** Receives an application, or finds the same one again. `applicant` must be the subject
   * authenticated for this call, with possession of its key proven. Grants nothing.
   * `intent` is a declaration for the reviewer and never reaches the choice of a policy. */
  async receive(submitted: Application, intent: string | null, now: number, approvalRequired: ApprovalRequired): Promise<Receipt> {
    const { applicant: { principal, delegator, binding }, audience, expiresAt } = submitted;
    const requests = canonicalJson(submitted.requests);
    canonicalJson([submitted.id, audience, intent]); // Text that is not well formed would be altered when stored.
    if (now >= expiresAt || now >= binding.validUntil) return { status: 'refused' };
    // The insert refuses a subject that is not the current registration, and a policy withdrawn since.
    const adopted = adoptPolicies({ now, application: submitted, registration: { ...submitted.applicant, active: true },
      policies: await this.activePolicies(delegator, now), conditionHolds: cliCondition, approvalRequired });
    await this.db.prepare(`INSERT INTO assertion_applications
      (id, method, principal, application_key, human_id, binding_id, key_thumbprint, audience, requests, policies, intent, received_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(internalId(), binding.method, principal, submitted.id, delegator, binding.id, binding.keyThumbprint,
        audience, requests, canonicalJson(adopted.map(p => p && p.id)), intent, now, expiresAt).all();
    const { results: [row] } = await this.db.prepare(`SELECT a.* FROM assertion_applications a
      WHERE a.method = ?1 AND a.principal = ?2 AND a.application_key = ?3 AND EXISTS (
        SELECT 1 FROM current_registrations WHERE method = ?1 AND principal = ?2 AND delegator = ?4 AND binding_id = ?5
          AND key_thumbprint = ?6 AND active AND valid_until > ?7)`)
      .bind(binding.method, principal, submitted.id, delegator, binding.id, binding.keyThumbprint, now).all<ApplicationRow>();
    if (!row) return { status: 'refused' };
    return row.human_id === delegator && row.binding_id === binding.id && row.key_thumbprint === binding.keyThumbprint
      && row.audience === audience && row.requests === requests && row.expires_at === expiresAt && row.intent === intent
      ? { status: 'received', id: row.id, application: readApplication(row, binding.validUntil),
        policyIds: JSON.parse(row.policies) as (string | null)[] } : { status: 'conflict' };
  }

  /** One application of this delegator by its internal id; null if there is none. */
  async review(id: string, delegator: string): Promise<ApplicationReview | null> {
    return (await this.reviews('a.id = ? AND a.human_id = ?', OLDEST_FIRST, id, delegator))[0] ?? null;
  }

  /** Undecided, unexpired applications that need a decision, oldest first. */
  async pending(delegator: string, now: number): Promise<readonly ApplicationReview[]> {
    return this.reviews(`a.human_id = ? AND a.expires_at > ? AND d.application_id IS NULL AND EXISTS (
      SELECT 1 FROM json_each(a.policies) e JOIN assertion_policies p ON p.id = e.value WHERE p.rule = 'ApprovalRequest')`, OLDEST_FIRST, delegator, now);
  }

  /** Every application of this delegator in any state, newest first. */
  async history(delegator: string, before: Position | null): Promise<{ readonly page: readonly ApplicationReview[]; readonly next: Position | null }> {
    const found = await (before ? this.reviews('a.human_id = ? AND (a.received_at, a.id) < (?, ?)', NEWEST_FIRST, delegator, before.at, before.id)
      : this.reviews('a.human_id = ?', NEWEST_FIRST, delegator));
    const page = found.slice(0, HISTORY_PAGE), last = page.at(-1);
    return { page, next: last && found.length > HISTORY_PAGE ? { at: last.receivedAt, id: last.id } : null };
  }

  /** Records the delegator's one decision on the application with this internal id. Issues
   * nothing. Throws when not recorded. */
  async decide(id: string, outcome: 'approved' | 'rejected', actor: ConsoleActor, now: number): Promise<void> {
    await this.db.prepare('INSERT INTO assertion_decisions (application_id, outcome, human_session_id, decided_at) VALUES (?, ?, ?, ?)')
      .bind(id, outcome, actor.sessionId, now).all();
  }

  /** Ends what rests on this approval and leaves the policies. Throws when not recorded. */
  async withdrawApproval(id: string, actor: ConsoleActor, now: number): Promise<void> {
    await this.db.prepare('INSERT INTO assertion_approval_withdrawals (application_id, human_session_id, withdrawn_at) VALUES (?, ?, ?)')
      .bind(id, actor.sessionId, now).all();
  }

  private async reviews(where: string, order: string, ...values: (string | number)[]): Promise<ApplicationReview[]> {
    const { results } = await this.db.prepare(`SELECT a.*, r.valid_until, d.outcome, d.human_session_id AS decided_by, d.decided_at,
        w.human_session_id AS withdrawn_by, w.withdrawn_at
      FROM assertion_applications a LEFT JOIN current_registrations r ON r.method = a.method AND r.binding_id = a.binding_id
      LEFT JOIN assertion_decisions d ON d.application_id = a.id
      LEFT JOIN assertion_approval_withdrawals w ON w.application_id = a.id
      WHERE ${where} ${order}`).bind(...values).all<ReviewRow>();
    return results.map(row => ({ id: row.id, application: readApplication(row, row.valid_until ?? 0),
      policyIds: JSON.parse(row.policies) as (string | null)[], intent: row.intent, receivedAt: row.received_at,
      decision: row.outcome && { outcome: row.outcome, sessionId: row.decided_by, at: row.decided_at, withdrawn: act(row.withdrawn_by, row.withdrawn_at) } }));
  }
}

/** The form the Console routes accept for an object ID. */
const internalId = (): string => base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));

const act = (sessionId: string | null, at: number): Act | null => sessionId === null ? null : { sessionId, at };

function readApplication(row: ApplicationRow, validUntil: number): Application {
  const applicant: AuthenticatedSubject = { principal: row.principal, delegator: row.human_id,
    binding: { method: row.method, id: row.binding_id, keyThumbprint: row.key_thumbprint, validUntil } };
  return { id: row.application_key, applicant, audience: row.audience, expiresAt: row.expires_at,
    requests: JSON.parse(row.requests) as Application['requests'] };
}
