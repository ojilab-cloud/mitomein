import type { Evidence } from '../domain/policy.js';
import type { ResolvedScope } from './scope.js';

/** The adapter must verify installation, organization, repositories and all effective permissions.
 * Submitted IDs are selectors, not evidence. No live GitHub implementation is provided.
 */
export type GithubScopeResolver = (input: ResolvedScope) => Promise<Evidence<ResolvedScope>>;
export const unavailableGithubScopeResolver: GithubScopeResolver = async () =>
  ({ status: 'unavailable', reason: 'github-resolver-unconfigured' });
