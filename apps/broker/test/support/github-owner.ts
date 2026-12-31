/** Synthetic read-only owner probe, separate from user-deliverable issuance responders. */
export function githubOwnerResponse(url: string, init: RequestInit | undefined, ids: {
  readonly installationId: number; readonly organizationId: number; readonly repositoryIds: readonly number[]; readonly userId: number;
  /** Members GitHub reports about each repository, such as its visibility. */
  readonly repository?: object;
}): Response | undefined {
  const path = new URL(url).pathname;
  const token = 'synthetic-owner-probe';
  if (path === `/app/installations/${ids.installationId}/access_tokens` && init?.method === 'POST'
    && JSON.parse(String(init.body)).permissions.members === 'read') {
    return Response.json({ token, expires_at: '2030-01-01T00:00:00Z', repository_selection: 'selected',
      repositories: ids.repositoryIds.map(id => ({ id, name: `repo-${id}`, owner: { id: ids.organizationId }, ...ids.repository })), permissions: { metadata: 'read', members: 'read' } });
  }
  if (new Headers(init?.headers).get('Authorization') !== `Bearer ${token}`) return undefined;
  if (path === '/installation/token' && init?.method === 'DELETE') return new Response(null, { status: 204 });
  if (path === `/user/${ids.userId}`) return Response.json({ id: ids.userId, login: 'current-user', type: 'User' });
  if (path === `/organizations/${ids.organizationId}`) return Response.json({ id: ids.organizationId, login: 'current-org' });
  if (path === '/orgs/current-org/memberships/current-user') return Response.json({ state: 'active', role: 'admin',
    user: { id: ids.userId, login: 'current-user' }, organization: { id: ids.organizationId, login: 'current-org' } });
  return undefined;
}
