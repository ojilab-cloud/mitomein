// Synthetic, explicitly approved delegation for the offline CLI smoke tests.
// Keep normal development separate from provider-mandatory request approval.
export const cliPermitPolicyId = 'p'.repeat(43);
export const cliWorkflowPolicyId = 'w'.repeat(43);
export async function seedCliDelegation(db, now, { workflows = false } = {}) {
  const insert = async (id, setId, name, operations, rule) => {
    const permissions = operations.map(operation => ({
      provider: 'github', resource: 'github:repository:3', operation: `github:${operation}`,
    }));
    await db.prepare(`INSERT INTO permission_sets
      (id, human_id, name, description, permissions, created_at, retired_at)
      VALUES (?, 'human', ?, 'Synthetic offline CLI fixture', ?, ?, NULL)`)
      .bind(setId, name, JSON.stringify(permissions), now - 1).run();
    await db.prepare(`INSERT INTO delegation_policies
      (id, human_id, name, description, condition, permission_set_id, rule,
       expires_at, max_grant_duration, created_at, revoked_at)
      VALUES (?, 'human', ?, 'Synthetic offline CLI fixture', ?, ?, ?, ?, 300, ?, NULL)`)
      .bind(id, name, JSON.stringify({ kind: 'cli' }), setId, rule, now + 1000, now - 1).run();
  };
  await insert(cliPermitPolicyId, 's'.repeat(43), 'cli-permit', ['metadata:read', 'contents:read', 'contents:write'], 'Permit');
  if (workflows) await insert(cliWorkflowPolicyId, 't'.repeat(43), 'cli-workflows', ['workflows:write'], 'ApprovalRequest');
}
