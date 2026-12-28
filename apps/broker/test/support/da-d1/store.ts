import { randomUUID } from 'node:crypto';
import type { Miniflare } from 'miniflare';
import { createDaIssuanceState, issueDaDelegation, withdrawDaEvidence,
  type DaApproval, type DaBinding, type DaDelegation, type DaEvidenceReference, type DaIssueRequest,
  type DaIssuanceChecks, type DaIssuanceResult, type DaIssuanceState, type DaPolicy } from '../../../src/domain/da-issuance.js';
import type { Evidence } from '../../../src/domain/policy.js';

export type LocalD1 = Awaited<ReturnType<Miniflare['getD1Database']>>;
export interface QueryMeasurement { readonly operation: 'snapshot' | 'commit' | 'withdraw'; readonly rowsRead: number; readonly rowsWritten: number; readonly duration: number }
type Row = { kind: 'config' | 'delegation' | 'policy' | 'approval'; body: string; withdrawn: number };
const bindingKey = (b: DaBinding): string => JSON.stringify([b.delegator.kind, b.delegator.id, b.delegatee, b.recipient, b.useMode]);

// UNION deduplicates cycles without a depth cutoff. The reference evaluator rejects
// cycles and missing parents; it alone owns policy/approval admission semantics.
const snapshotSql = `WITH RECURSIVE ancestors(id, parent_id, body) AS (
  SELECT id, parent_id, body FROM da_delegations WHERE id = ?1
  UNION
  SELECT d.id, d.parent_id, d.body FROM da_delegations d JOIN ancestors a ON d.id = a.parent_id
), policy_ids(id) AS (
  SELECT id FROM da_policies WHERE binding = ?2
  UNION SELECT json_extract(p.value, '$.policyId') FROM ancestors a, json_each(a.body, '$.policies') p
), approval_ids(id) AS (
  SELECT ?3 UNION SELECT json_extract(body, '$.approvalId') FROM ancestors
)
SELECT 'config' AS kind, body, 0 AS withdrawn FROM da_config WHERE singleton = 1
UNION ALL SELECT 'delegation', body, 0 FROM ancestors
UNION ALL SELECT 'policy', p.body, w.id IS NOT NULL FROM da_policies p
  LEFT JOIN da_withdrawals w ON w.kind = 'policy' AND w.id = p.id WHERE p.id IN (SELECT id FROM policy_ids)
UNION ALL SELECT 'approval', a.body, w.id IS NOT NULL FROM da_approvals a
  LEFT JOIN da_withdrawals w ON w.kind = 'approval' AND w.id = a.id WHERE a.id IN (SELECT id FROM approval_ids)`;

/** Test-only, single-Human experiment. Confirmed inputs and logical time retain
 * the reference prototype's external trust assumptions. No production callers. */
export class LocalDaStore {
  constructor(private readonly db: LocalD1, private readonly measure: (m: QueryMeasurement) => void = () => {}) {}

  async initialize(config: Parameters<typeof createDaIssuanceState>[0], confirmed: Parameters<typeof createDaIssuanceState>[1]): Promise<void> {
    const state = createDaIssuanceState(config, confirmed);
    await this.db.batch([
      this.db.prepare('INSERT INTO da_config VALUES (1, ?)').bind(JSON.stringify({ human: state.human, maxTtl: state.maxTtl, now: state.now })),
      ...state.policies.map(p => this.db.prepare('INSERT INTO da_policies VALUES (?, ?, ?)').bind(p.policy.id, bindingKey(p.binding), JSON.stringify(p))),
      ...state.approvals.map(a => this.db.prepare('INSERT INTO da_approvals VALUES (?, ?)').bind(a.id, JSON.stringify(a))),
    ]);
  }

  async issue(inputRequest: DaIssueRequest, inputChecks: DaIssuanceChecks, now: number): Promise<
    | { readonly status: 'issued'; readonly delegation: DaDelegation }
    | { readonly status: 'rejected'; readonly reason: Extract<DaIssuanceResult, { status: 'rejected' }>['reason'] | 'withdrawn-at-commit' }
  > {
    const request = structuredClone(inputRequest);
    const checks = structuredClone(inputChecks);
    const result = await this.db.prepare(snapshotSql).bind(request.parentId, bindingKey(request.context), request.approvalId).all<Row>();
    this.measure({ operation: 'snapshot', rowsRead: result.meta.rows_read, rowsWritten: result.meta.rows_written, duration: result.meta.duration });
    const configRow = result.results.find(r => r.kind === 'config');
    if (!configRow) throw new Error('DA instance is not initialized');
    const config = JSON.parse(configRow.body) as Pick<DaIssuanceState, 'human' | 'maxTtl' | 'now'>;
    if (!Number.isSafeInteger(now) || now < config.now) return { status: 'rejected', reason: 'input' };
    const policies = result.results.filter(r => r.kind === 'policy').map(r => JSON.parse(r.body) as DaPolicy);
    const approvals = result.results.filter(r => r.kind === 'approval').map(r => JSON.parse(r.body) as DaApproval);
    const delegations = result.results.filter(r => r.kind === 'delegation').map(r => JSON.parse(r.body) as DaDelegation);
    const withdrawals: DaEvidenceReference[] = result.results.filter(r => r.withdrawn).map(r => r.kind === 'policy'
      ? { kind: 'policy', id: (JSON.parse(r.body) as DaPolicy).policy.id }
      : { kind: 'approval', id: (JSON.parse(r.body) as DaApproval).id });
    const state: DaIssuanceState = { ...config, now, serial: 0, policies, approvals, delegations, withdrawals };
    const decision = issueDaDelegation(state, request, checks);
    if (decision.status === 'rejected') return { status: 'rejected', reason: decision.reason };
    // IDs are opaque here, not a copied in-memory counter. A collision fails the
    // primary key rather than overwriting a record or silently reissuing it.
    const delegation: DaDelegation = { ...decision.delegation, id: randomUUID() };
    const dependencies: DaEvidenceReference[] = [...delegations, delegation].flatMap(d => [
      ...d.policies.map(p => ({ kind: 'policy' as const, id: p.policyId })),
      ...(d.approvalId === null ? [] : [{ kind: 'approval' as const, id: d.approvalId }]),
    ]);
    // The read is not a lock. Immutable records plus this predicate make the write
    // the serialization point, including withdrawals committed after the read.
    // One JSON parameter avoids bind-count growth with ancestry depth.
    const committed = await this.db.prepare(`INSERT INTO da_delegations (id, parent_id, body)
      SELECT ?1, ?2, ?3 WHERE NOT EXISTS (
        SELECT 1 FROM json_each(?4) dep JOIN da_withdrawals w
          ON w.kind = json_extract(dep.value, '$.kind') AND w.id = json_extract(dep.value, '$.id')
      )`).bind(delegation.id, delegation.parentId, JSON.stringify(delegation), JSON.stringify(dependencies)).run();
    this.measure({ operation: 'commit', rowsRead: committed.meta.rows_read, rowsWritten: committed.meta.rows_written, duration: committed.meta.duration });
    return committed.meta.changes === 1 ? { status: 'issued', delegation } : { status: 'rejected', reason: 'withdrawn-at-commit' };
  }

  async readDelegation(id: string): Promise<DaDelegation | null> {
    const row = await this.db.prepare('SELECT body FROM da_delegations WHERE id = ?').bind(id).first<{ body: string }>();
    return row ? JSON.parse(row.body) as DaDelegation : null;
  }

  async withdraw(inputConfirmation: Evidence<{ readonly human: string; readonly reference: DaEvidenceReference }>): Promise<void> {
    const confirmation = structuredClone(inputConfirmation);
    const row = await this.db.prepare('SELECT body FROM da_config WHERE singleton = 1').first<{ body: string }>();
    if (!row) throw new Error('DA instance is not initialized');
    const config = JSON.parse(row.body) as Pick<DaIssuanceState, 'human' | 'maxTtl' | 'now'>;
    const state = withdrawDaEvidence({ ...config, serial: 0, policies: [], approvals: [], withdrawals: [], delegations: [] }, confirmation);
    const reference = state.withdrawals[0]!;
    const result = await this.db.prepare('INSERT INTO da_withdrawals (kind, id) VALUES (?, ?) ON CONFLICT DO NOTHING').bind(reference.kind, reference.id).run();
    this.measure({ operation: 'withdraw', rowsRead: result.meta.rows_read, rowsWritten: result.meta.rows_written, duration: result.meta.duration });
  }
}
