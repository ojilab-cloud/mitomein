import type { Capability, Evidence } from "../domain/policy.js";

/** This table classifies policy, not verified GitHub command compatibility. */
const permissionPolicy = {
  metadata: ["repository", "preapproved"],
  checks: ["repository", "preapproved"],
  statuses: ["repository", "preapproved"],
  contents: ["repository", "preapproved"],
  pull_requests: ["repository", "preapproved"],
  issues: ["repository", "preapproved"],
  actions: ["repository", "preapproved"],
  workflows: ["repository", "mandatory"],
  administration: ["repository", "mandatory"],
  organization_administration: ["organization", "mandatory"],
  members: ["organization", "mandatory"],
  secrets: ["repository", "mandatory"],
  organization_secrets: ["organization", "mandatory"],
  repository_hooks: ["repository", "mandatory"],
  organization_hooks: ["organization", "mandatory"],
  organization_self_hosted_runners: ["organization", "mandatory"],
} as const;

/** Resource kind uses the same table as issuance preparation. */
export function permissionResourceKind(name: string): 'repository' | 'organization' | undefined {
  return Object.hasOwn(permissionPolicy, name) ? permissionPolicy[name as Permission][0] : undefined;
}

export const maxGithubRepositories = 10;

type Permission = keyof typeof permissionPolicy;
export type PermissionLevel = "read" | "write";
export type PermissionClassification = "preapproved" | "mandatory" | "unsupported";

export function classifyPermission(name: string): PermissionClassification {
  return Object.hasOwn(permissionPolicy, name) ? permissionPolicy[name as Permission][1] : "unsupported";
}

/** A trusted resolver must bind these IDs to the same installation and organization.
 * Repositories include incidental access even for organization-only permissions.
 * This module neither resolves targets nor establishes that GitHub enforces a scope.
 */
export interface ResolvedScope {
  readonly installationId: number;
  readonly organizationId: number;
  readonly repositoryIds: readonly number[];
  readonly permissions: Readonly<Record<string, PermissionLevel>>;
}

export interface InstallationTokenRequest {
  readonly installationId: number;
  readonly body: {
    readonly repository_ids: readonly number[];
    readonly permissions: Readonly<Record<string, PermissionLevel>>;
  };
}

type Rejection = { readonly status: "rejected"; readonly decision: "Deny"; readonly reason: string };
export type PreparedScope = {
  readonly status: "prepared";
  readonly request: InstallationTokenRequest;
  readonly capabilities: readonly Capability[];
  readonly mandatoryApproval: Evidence<readonly Capability[]>;
};

const reject = (reason: string): Rejection => ({ status: "rejected", decision: "Deny", reason });
const validId = (id: unknown): id is number => typeof id === "number" && Number.isSafeInteger(id) && id > 0;
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Supported provider levels are shared by preparation and response sanitization. */
export function isSupportedPermissionLevel(name: string, level: unknown): level is PermissionLevel {
  if (classifyPermission(name) === "unsupported") return false;
  if (name === "metadata" || name === "checks" || name === "statuses") return level === "read";
  if (name === "workflows") return level === "write";
  return level === "read" || level === "write";
}

function permissions(value: unknown): Record<string, PermissionLevel> | null {
  if (!record(value) || Object.keys(value).length === 0) return null;
  const result: Record<string, PermissionLevel> = {};
  for (const [name, level] of Object.entries(value)) {
    if (!isSupportedPermissionLevel(name, level)) return null;
    result[name] = level;
  }
  return result;
}

/** Pure preparation only. A prepared scope is not a Grant or permission to issue.
 * Callers must evaluate all capabilities and pass mandatoryApproval to the core.
 */
export function prepareInstallationTokenRequest(scope: Evidence<ResolvedScope>): PreparedScope | Rejection {
  if (scope.status !== "verified") return reject("unresolved-target");
  const value = scope.value;
  const levels = permissions(value.permissions);
  if (!validId(value.installationId) || !validId(value.organizationId)
    || !Array.isArray(value.repositoryIds) || value.repositoryIds.length === 0 || value.repositoryIds.length > maxGithubRepositories
    || !value.repositoryIds.every(validId) || new Set(value.repositoryIds).size !== value.repositoryIds.length) {
    return reject("invalid-target");
  }
  if (levels === null) return reject("unsupported-or-empty-permissions");
  if (Object.keys(levels).some((name) => permissionPolicy[name as Permission][0] === "repository")
    && levels.metadata !== "read") return reject("missing-metadata-read");
  const capabilities: Capability[] = [];
  const mandatory: Capability[] = [];
  for (const [name, level] of Object.entries(levels)) {
    const [target, approval] = permissionPolicy[name as Permission];
    const resources = target === "organization"
      ? [`github:organization:${value.organizationId}`]
      : value.repositoryIds.map((id) => `github:repository:${id}`);
    for (const resource of resources) {
      const capability = { resource, operation: `github:${name}:${level}` };
      capabilities.push(capability);
      if (approval === "mandatory") mandatory.push(capability);
    }
  }
  return {
    status: "prepared",
    request: { installationId: value.installationId, body: { repository_ids: [...value.repositoryIds], permissions: levels } },
    capabilities,
    mandatoryApproval: { status: "verified", value: mandatory },
  };
}

/** Compare a complete, trusted issuance response with the exact resolved Grant scope.
 * Missing/paginated/unknown scope is never inferred from the issuance request.
 * No token value is returned or included in diagnostics. Additional implicit rights
 * (including metadata) must not be silently exempted from the Grant comparison.
 */
export function verifyInstallationTokenScope(grant: Evidence<ResolvedScope>, response: Evidence<unknown>, target: { readonly organizationId: number }):
  { readonly status: "matched" } | Rejection {
  const prepared = prepareInstallationTokenRequest(grant);
  if (prepared.status === "rejected") return prepared;
  if (grant.status !== 'verified' || target.organizationId !== grant.value.organizationId) return reject('organization-scope-mismatch');
  if (response.status !== "verified" || !record(response.value)) return reject("uncertain-response");
  const value = response.value;
  if (value.repository_selection !== "selected" || !Array.isArray(value.repositories)) return reject("uncertain-repositories");
  const ids: number[] = [];
  for (const repository of value.repositories) {
    if (!record(repository) || !validId(repository.id)) return reject("uncertain-repositories");
    if (!validId(repository.ownerId) || repository.ownerId !== target.organizationId) return reject("repository-scope-mismatch");
    ids.push(repository.id);
  }
  const expected = prepared.request.body;
  if (new Set(ids).size !== ids.length || ids.length !== expected.repository_ids.length
    || !ids.every((id) => expected.repository_ids.includes(id))) return reject("repository-scope-mismatch");
  const actual = permissions(value.permissions);
  if (actual === null) return reject("uncertain-permissions");
  if (Object.keys(actual).length !== Object.keys(expected.permissions).length
    || Object.entries(actual).some(([name, level]) => expected.permissions[name] !== level)) {
    return reject("permission-scope-mismatch");
  }
  return { status: "matched" };
}
