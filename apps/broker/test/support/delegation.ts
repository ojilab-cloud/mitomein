import type { DatabaseSync } from 'node:sqlite';
import type { Capability } from '../../src/domain/policy.js';

export interface DelegationFixture {
  policyId?: string;
  setId?: string;
  humanId?: string;
  permissions: readonly Capability[];
  rule?: 'Permit' | 'ApprovalRequest';
  condition?: { kind: 'cli' } | { kind: 'cli-session'; sessionId: string };
  createdAt?: number;
  expiresAt?: number | null;
  maxGrantDuration?: number;
}

/** Seed explicit Human-approved, immutable delegation, without legacy authority records. */
export function delegationStatements(input: DelegationFixture) {
  const policyId = input.policyId ?? 'policy';
  const humanId = input.humanId ?? 'human';
  const setId = input.setId ?? `set-${policyId}`;
  const createdAt = input.createdAt ?? 0;
  return [
    { sql: `INSERT INTO permission_sets (id, human_id, name, description, permissions, created_at, retired_at)
      VALUES (?, ?, ?, '', ?, ?, NULL)`, values: [setId, humanId, setId,
      JSON.stringify(input.permissions.map(permission => ({ provider: 'github', ...permission }))), createdAt] },
    { sql: `INSERT INTO delegation_policies (id, human_id, name, description, condition, permission_set_id,
      rule, expires_at, max_grant_duration, created_at, revoked_at) VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, NULL)`,
    values: [policyId, humanId, policyId, JSON.stringify(input.condition ?? { kind: 'cli' }), setId,
      input.rule ?? 'Permit', input.expiresAt === undefined ? 1000 : input.expiresAt,
      input.maxGrantDuration ?? 100, createdAt] },
  ];
}

export function seedDelegation(db: DatabaseSync, input: DelegationFixture): void {
  for (const { sql, values } of delegationStatements(input)) db.prepare(sql).run(...values);
}
