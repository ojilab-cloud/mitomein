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

interface ApplicationRow {
  id: string; method: string; principal: string; application_key: string; human_id: string; binding_id: string;
  key_thumbprint: string; audience: string; requests: string;
  policies: string; intent: string | null; expires_at: number;
}
interface PolicyRow {
  id: string; human_id: string; condition: string; audiences: string; permissions: string; conditions: string;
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
    const { results } = await this.db.prepare(`SELECT * FROM assertion_policies p
      WHERE human_id = ? AND created_at <= ? AND (expires_at IS NULL OR expires_at > ?)
        AND NOT EXISTS (SELECT 1 FROM assertion_policy_withdrawals w WHERE w.policy_id = p.id) ORDER BY id`)
      .bind(delegator, now, now).all<PolicyRow>();
    return results.map(row => ({ id: row.id, delegator: row.human_id, condition: JSON.parse(row.condition) as PolicyCondition,
      audiences: JSON.parse(row.audiences) as string[], permissions: JSON.parse(row.permissions) as Permission[],
      conditions: JSON.parse(row.conditions) as AdoptedPolicy<PolicyCondition>['conditions'],
      rule: row.rule, validFrom: row.created_at, validUntil: row.expires_at, active: true }));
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
}

/** The form the Console routes accept for an object ID. */
const internalId = (): string => base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));

function readApplication(row: ApplicationRow, validUntil: number): Application {
  const applicant: AuthenticatedSubject = { principal: row.principal, delegator: row.human_id,
    binding: { method: row.method, id: row.binding_id, keyThumbprint: row.key_thumbprint, validUntil } };
  return { id: row.application_key, applicant, audience: row.audience, expiresAt: row.expires_at,
    requests: JSON.parse(row.requests) as Application['requests'] };
}
