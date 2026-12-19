import { describe, expect, it } from "vitest";
import { evaluatePolicy, type Evidence } from "../src/domain/policy";
import {
  classifyPermission, prepareInstallationTokenRequest, verifyInstallationTokenScope as verifyScope,
  type ResolvedScope,
} from "../src/github/scope";

const verifyInstallationTokenScope = (grant: Evidence<ResolvedScope>, response: Evidence<unknown>) =>
  verifyScope(grant, response, { organizationId: 2 });
const verified = <T>(value: T): Evidence<T> => ({ status: "verified", value });
const unavailable = { status: "unavailable", reason: "Not resolved" } as const;
const scope: ResolvedScope = {
  installationId: 1, organizationId: 2, repositoryIds: [3, 4], permissions: { metadata: "read", contents: "write" },
};
const response = {
  repository_selection: "selected", repositories: [{ id: 4, ownerId: 2 }, { id: 3, ownerId: 2 }], permissions: { contents: "write", metadata: "read" },
};
const preapproved = ["contents", "pull_requests", "issues", "actions"];
const readOnly = ["metadata", "checks", "statuses"];
const mandatory = [
  "workflows", "administration", "organization_administration", "members", "secrets",
  "organization_secrets", "repository_hooks", "organization_hooks", "organization_self_hosted_runners",
];

function decision(value: ResolvedScope, omitFrom?: "authority" | "policy") {
  const prepared = prepareInstallationTokenRequest(verified(value));
  if (prepared.status !== "prepared") return prepared;
  const capabilities = prepared.capabilities;
  return evaluatePolicy({
    now: 1,
    request: verified({ id: "request", delegator: "human", workload: "workload", session: "session",
      recipient: "cli", expiresAt: 10, grantExpiresAt: 10, effectiveCapabilities: verified(capabilities) }),
    session: verified({ id: "session", delegator: "human", workload: "workload", recipient: "cli",
      active: true, loginActive: true, expiresAt: 20 }),
    authority: verified({ id: "authority", delegator: "human", active: true,
      capabilities: omitFrom === "authority" ? capabilities.filter(c => c.operation !== "github:metadata:read") : capabilities }),
    policies: verified([{ id: "policy", version: "1", approvalId: "approval", active: true,
      validFrom: 0, validUntil: 20, delegator: "human", principalSet: { kind: "delegator-cli-workloads" }, maxGrantDuration: 15,
      rules: capabilities.filter(c => omitFrom !== "policy" || c.operation !== "github:metadata:read")
        .map((c) => ({ ...c, effect: "Permit" })) }]),
    mandatoryApproval: prepared.mandatoryApproval,
  });
}

describe("GitHub permission policy table", () => {
  it.each(preapproved)("allows preapproval for %s without adding workflows", (name) => {
    expect(classifyPermission(name)).toBe("preapproved");
    const value = { ...scope, permissions: { metadata: "read" as const, [name]: "write" as const } };
    expect(decision(value)).toMatchObject({ decision: "Permit" });
    const prepared = prepareInstallationTokenRequest(verified(value));
    expect(prepared).toMatchObject({ request: { body: { permissions: value.permissions } } });
    if (prepared.status === "prepared") expect(prepared.request.body.permissions).not.toHaveProperty("workflows");
  });

  it.each(readOnly)("models %s read explicitly at repository scope and rejects write", (name) => {
    expect(classifyPermission(name)).toBe("preapproved");
    const value = { ...scope, permissions: { metadata: "read" as const, [name]: "read" as const } };
    expect(decision(value)).toMatchObject({ decision: "Permit" });
    expect(prepareInstallationTokenRequest(verified(value))).toMatchObject({
      capabilities: expect.arrayContaining(scope.repositoryIds.map(id => ({ resource: `github:repository:${id}`, operation: `github:${name}:read` }))),
    });
    expect(decision({ ...value, permissions: { ...value.permissions, [name]: "write" } })).toMatchObject({ decision: "Deny" });
  });

  it.each(["authority", "policy"] as const)("requires explicit metadata coverage in %s", (source) => {
    expect(decision(scope, source)).toMatchObject({ decision: "Deny" });
  });

  it.each([...preapproved, ...mandatory.filter(name => !name.startsWith("organization_") && name !== "members"), "checks", "statuses"])(
    "denies repository permission %s without explicitly requested metadata read", name => {
      expect(decision({ ...scope, permissions: { [name]: name === "checks" || name === "statuses" ? "read" : "write" } }))
        .toMatchObject({ status: "rejected", decision: "Deny", reason: "missing-metadata-read" });
    });

  it.each(mandatory)("requires approval for %s even alongside preapproved development rights", (name) => {
    expect(classifyPermission(name)).toBe("mandatory");
    expect(decision({ ...scope, permissions: { metadata: "read", contents: "write", [name]: "write" } }))
      .toMatchObject({ status: "evaluated", decision: "RequireApproval" });
    if (name !== "workflows") {
      expect(decision({ ...scope, permissions: { metadata: "read", [name]: "read" } })).toMatchObject({ decision: "RequireApproval" });
    }
  });

  it.each(["packages", "admin:org", "unknown", "toString", "__proto__"])("denies unsupported %s", (name) => {
    expect(classifyPermission(name)).toBe("unsupported");
    expect(decision({ ...scope, permissions: { metadata: "read", contents: "read", [name]: "write" } }))
      .toMatchObject({ status: "rejected", decision: "Deny" });
  });

  it("evaluates organization-only permissions without adding repository metadata", () => {
    const prepared = prepareInstallationTokenRequest(verified({ ...scope, permissions: { members: "write" } }));
    expect(prepared).toMatchObject({ capabilities: [{ resource: "github:organization:2", operation: "github:members:write" }] });
    if (prepared.status === "prepared") expect(prepared.request.body.permissions).toEqual({ members: "write" });
  });
});

describe("explicit installation token request", () => {
  it("always specifies exact IDs and permissions and copies caller-owned inputs", () => {
    const value = { ...scope, repositoryIds: [3], permissions: { metadata: "read" as const, contents: "read" as const } };
    const prepared = prepareInstallationTokenRequest(verified(value));
    expect(prepared).toMatchObject({ request: { installationId: 1, body: { repository_ids: [3], permissions: value.permissions } } });
    value.repositoryIds.push(99);
    delete (value.permissions as Partial<typeof value.permissions>).metadata;
    if (prepared.status === "prepared") {
      expect(prepared.request.body.repository_ids).toEqual([3]);
      expect(prepared.request.body.permissions.metadata).toBe("read");
    }
  });

  it("does not resolve uncertain targets", () => {
    expect(prepareInstallationTokenRequest(unavailable)).toMatchObject({ status: "rejected" });
  });

  it.each([
    { repositoryIds: [] }, { repositoryIds: [0] }, { repositoryIds: [3, 3] },
    { repositoryIds: Array.from({ length: 11 }, (_, i) => i + 1) },
    { repositoryIds: [Number.MAX_SAFE_INTEGER + 1] }, { installationId: 0 }, { organizationId: NaN },
    { permissions: {} }, { permissions: { metadata: "read", workflows: "read" } }, { permissions: { contents: "admin" } },
  ])("rejects empty, invalid or unsupported input %j", (changes) => {
    expect(prepareInstallationTokenRequest(verified({ ...scope, ...changes } as ResolvedScope)))
      .toMatchObject({ status: "rejected" });
  });
});

describe("issuance scope verification (synthetic fixtures, not real GitHub evidence)", () => {
  it("accepts complete exact scope including metadata, independent of order", () => {
    expect(verifyInstallationTokenScope(verified(scope), verified(response))).toEqual({ status: "matched" });
  });

  it.each([
    { repositories: [{ id: 3, ownerId: 2 }] }, { repositories: [{ id: 3, ownerId: 2 }, { id: 4, ownerId: 2 }, { id: 5, ownerId: 2 }] },
    { repositories: [{ id: 3 }, { id: 4, ownerId: 2 }] },
    ...[4, 0, -1, 2.5, '2', undefined].map(ownerId => ({ repositories: [{ id: 3, ownerId }, { id: 4, ownerId: 2 }] })),
    { repositories: [{ id: 3, ownerId: 2 }, { id: 5, ownerId: 2 }] },
    { repositories: [{ id: 3, ownerId: 2 }, { id: 3, ownerId: 2 }] },
    { repositories: [{ id: "3", ownerId: 2 }, { id: 4, ownerId: 2 }] }, { repositories: null }, { repositories: undefined },
    { repository_selection: "all" }, { repository_selection: undefined },
    { permissions: {} }, { permissions: undefined }, { permissions: { metadata: "read", contents: "read" } },
    { permissions: { contents: "write" } }, { permissions: { metadata: "write", contents: "write" } },
    ...["issues", "checks", "statuses", "unknown"].map(name => ({ permissions: { ...response.permissions, [name]: "read" } })),
    ...readOnly.map(name => ({ permissions: { ...response.permissions, [name]: "write" } })),
    { permissions: { contents: "admin" } },
  ])("rejects excessive, insufficient or uncertain response %j", (changes) => {
    expect(verifyInstallationTokenScope(verified(scope), verified({ ...response, ...changes })))
      .toMatchObject({ status: "rejected" });
  });

  it('rejects an owner comparison target different from the Grant organization', () => {
    expect(verifyScope(verified(scope), verified(response), { organizationId: 4 })).toMatchObject({ status: 'rejected' });
  });

  it("rejects metadata added to an organization-only Grant", () => {
    expect(verifyInstallationTokenScope(verified({ ...scope, permissions: { members: "read" } }),
      verified({ ...response, permissions: { members: "read", metadata: "read" } })))
      .toMatchObject({ status: "rejected", reason: "permission-scope-mismatch" });
  });

  it("rejects write when only read was granted", () => {
    expect(verifyInstallationTokenScope(verified({ ...scope, permissions: { metadata: "read", contents: "read" } }), verified(response)))
      .toMatchObject({ status: "rejected" });
  });

  it("rejects unavailable or malformed evidence without returning secrets", () => {
    expect(verifyInstallationTokenScope(unavailable, verified(response))).toMatchObject({ status: "rejected" });
    for (const value of [null, [], "secret", { token: "secret" }]) {
      const result = verifyInstallationTokenScope(verified(scope), verified(value));
      expect(result).toMatchObject({ status: "rejected" });
      expect(JSON.stringify(result)).not.toContain("secret");
    }
    expect(verifyInstallationTokenScope(verified(scope), unavailable)).toMatchObject({ status: "rejected" });
  });
});
