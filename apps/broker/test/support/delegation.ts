import { base64urlEncode } from '@mitomein/base64url';
import type { DatabaseSync } from 'node:sqlite';
import type { Capability, PolicyCondition } from '../../src/domain/policy.js';
import type { StoreDatabase } from '../../src/store/index.js';
import { ManagementStore } from '../../src/store/management.js';

export const contents = { rprv: 'github', resource: 'github:repository:42', operation: 'github:contents:read' };
export const metadata = { ...contents, operation: 'github:metadata:read' };

/** Use the same creation and revocation path as Console, on a synthetic repository. */
export function managedPolicies(db: StoreDatabase, now: number, human = 'owner', session = 'console') {
  const management = new ManagementStore(db);
  const newId = () => base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
  return {
    async create(permissions: readonly Capability[], rule: 'Permit' | 'ApprovalRequest', expiresAt: number | null = null,
      condition: PolicyCondition = { kind: 'cli' }) {
      const permissionSetId = await management.save(newId(), human, session, { kind: 'set_create', name: 'set', description: '',
        permissions: permissions.map(({ resource, operation }) => ({ provider: 'github', resource, operation })) }, now);
      return management.save(newId(), human, session, { kind: 'policy_create', name: 'policy', description: '',
        permissionSetId, rule, condition, expiresAt, maxGrantDuration: 600 }, now);
    },
    revoke: (id: string, at = now) => management.save(newId(), human, session, { kind: 'policy_revoke', id }, at),
  };
}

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
