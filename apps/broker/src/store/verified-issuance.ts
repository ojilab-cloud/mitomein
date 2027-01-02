import type { IssuanceRecords, IssueResult, RevocationResult, WithheldReason } from '../domain/credential-delivery.js';
import type { AuthorizedExercise } from '../domain/delegated-exercise.js';
import type { Principal } from '../domain/delegation-assertion.js';
import type { StoreDatabase } from './index.js';
import type { VerifiedPresentation } from './presentation-replay.js';

declare const fixed: unique symbol;
/** SQL over the claim `i` (a row of `verified_issuances`), true only while `i.integration` is
 * valid now and may serve this delegator. */
export type IntegrationCondition = string & { readonly [fixed]: true };
/** The only way to make one is a literal in code. As a template tag without parameters for
 * values, it accepts neither a string from settings or a request nor an interpolation. */
export const integrationCondition = (literal: TemplateStringsArray): IntegrationCondition => literal[0] as IntegrationCondition;

/** By RPrv; one without an entry is refused. Each condition is part of the statement that
 * records, so no change can fall between checking and recording. */
export type IntegrationConditions = ReadonlyMap<string, IntegrationCondition>;

export interface IssuanceClaim {
  readonly id: string;
  /** Already accepted by `PresentationReplayStore.consume`. */
  readonly presentation: Omit<VerifiedPresentation, 'expiresAt'>;
  readonly exercise: AuthorizedExercise;
  /** The integration that will issue, chosen by the RPrv's adapter and not by the request. */
  readonly integration: string;
  /** The latest Provider expiry to accept. */
  readonly notAfter: number;
}

/** Both parts are authenticated for the current request, and both must match the record. */
export interface VerifiedRecipient {
  readonly keyThumbprint: string;
  readonly principal: Principal;
}
const RECIPIENT = 'i.id = ? AND i.presenter_key_thumbprint = ? AND i.delegatee_issuer = ? AND i.delegatee_subject = ?';
const recipientValues = (id: string, { keyThumbprint, principal }: VerifiedRecipient) =>
  [id, keyThumbprint, principal.issuer, principal.subject];

type Step = 'result' | 'handover' | 'revocation_request' | 'revocation_result';

/** Issuances by a verifier. It records what the verifier confirmed, and never asks the DA.
 * The recipient is the presenter's key thumbprint: only direct handover is supported.
 * docs/contracts/storage/index.html#verified-issuance-records */
export class VerifiedIssuanceStore implements IssuanceRecords {
  constructor(private readonly db: StoreDatabase, private readonly integrations: IntegrationConditions) {}

  /** Issue only on true, and only once. After an exception the claim may exist: do not issue. */
  async claim({ id, presentation: p, exercise, integration, notAfter }: IssuanceClaim, now: number): Promise<boolean> {
    const { delegator, delegatee, grounds } = exercise;
    const rprv = grounds[0]?.permission.rprv;
    const condition = rprv === undefined ? undefined : this.integrations.get(rprv);
    // One integration issues one Credential, so it cannot answer for another RPrv.
    if (rprv === undefined || !condition || grounds.some(g => g.permission.rprv !== rprv)) return false;
    return this.inserted(`INSERT INTO verified_issuances
      (id, audience, presenter_key_thumbprint, nonce, delegator_issuer, delegator_subject,
        delegatee_issuer, delegatee_subject, rprv, integration, grounds, not_after, claimed_at)
      SELECT * FROM (SELECT ? AS id, ? AS audience, ? AS presenter_key_thumbprint, ? AS nonce,
        ? AS delegator_issuer, ? AS delegator_subject, ? AS delegatee_issuer, ? AS delegatee_subject,
        ? AS rprv, ? AS integration, ? AS grounds, ? AS not_after, ? AS claimed_at) i
      WHERE (${condition}) RETURNING id`, [
      id, p.audience, p.presenterKeyThumbprint, p.nonce, delegator.issuer, delegator.subject,
      delegatee.issuer, delegatee.subject, rprv, integration, JSON.stringify(grounds), notAfter, now]);
  }

  recordProviderResult(id: string, result: IssueResult<unknown>['status'], expiresAt: number | null, now: number): Promise<boolean> {
    return this.append(id, 'result', result, now, expiresAt);
  }

  deliver(id: string, recipient: string, now: number): Promise<boolean> {
    // The RPrv of the claim selects its own condition; one that is no longer configured has none.
    const conditions = [...this.integrations.values()].map(condition => `(i.rprv = ? AND (${condition}))`);
    return this.inserted(`INSERT INTO verified_issuance_events (issuance_id, step, outcome, occurred_at)
      SELECT i.id, 'handover', 'delivered', ? FROM verified_issuances i
      WHERE i.id = ? AND i.presenter_key_thumbprint = ? AND (${conditions.join(' OR ') || '0'})
      RETURNING issuance_id`, [now, id, recipient, ...this.integrations.keys()]);
  }

  withhold(id: string, reason: WithheldReason, now: number): Promise<boolean> {
    return this.append(id, 'handover', reason, now);
  }

  recordRevocation(id: string, result: 'requested' | RevocationResult, _actor: 'broker', now: number): Promise<boolean> {
    return this.append(id, result === 'requested' ? 'revocation_request' : 'revocation_result', result, now);
  }

  /** null unless issued for this recipient. `expiresAt` is null while no Provider expiry is recorded. */
  async issuedTo(id: string, recipient: VerifiedRecipient): Promise<{ readonly expiresAt: number | null } | null> {
    const { results } = await this.db.prepare(`SELECT e.provider_expires_at AS expiresAt FROM verified_issuances i
      LEFT JOIN verified_issuance_events e ON e.issuance_id = i.id AND e.step = 'result' WHERE ${RECIPIENT}`)
      .bind(...recipientValues(id, recipient)).all<{ expiresAt: number | null }>();
    return results[0] ?? null;
  }

  /** Records what the recipient says about a delivered Credential, at most once. The request and
   * its result are one statement, so neither stays alone nor mixes with a revocation by the
   * Broker. Needs no integration: one that has ended must not prevent the report. */
  async reportRevocation(id: string, recipient: VerifiedRecipient, result: RevocationResult, now: number): Promise<boolean> {
    const { results } = await this.db.prepare(`INSERT INTO verified_issuance_events (issuance_id, step, outcome, occurred_at, actor)
      SELECT i.id, s.step, s.outcome, ?, 'recipient' FROM verified_issuances i
      JOIN (SELECT 1 AS position, 'revocation_request' AS step, 'requested' AS outcome
        UNION ALL SELECT 2, 'revocation_result', ?) s
      WHERE ${RECIPIENT}
        AND EXISTS (SELECT 1 FROM verified_issuance_events WHERE issuance_id = i.id AND step = 'handover' AND outcome = 'delivered')
        AND NOT EXISTS (SELECT 1 FROM verified_issuance_events WHERE issuance_id = i.id AND step = 'revocation_request')
      ORDER BY s.position RETURNING step`).bind(now, result, ...recipientValues(id, recipient)).all();
    return results.length === 2;
  }

  /** The triggers in 0018 refuse a repeated or premature step. */
  private append(id: string, step: Step, outcome: string, now: number, expiresAt: number | null = null): Promise<boolean> {
    return this.inserted(`INSERT INTO verified_issuance_events (issuance_id, step, outcome, occurred_at, provider_expires_at)
      SELECT id, ?, ?, ?, ? FROM verified_issuances WHERE id = ? RETURNING issuance_id`, [step, outcome, now, expiresAt, id]);
  }

  private async inserted(sql: string, values: (string | number | null)[]): Promise<boolean> {
    return (await this.db.prepare(sql).bind(...values).all()).results.length === 1;
  }
}
