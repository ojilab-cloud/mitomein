import { describe, expect, it } from "vitest";
import { evaluatePolicy, type Evidence } from "../src/domain/policy";
import {
  classifyPermission, prepareInstallationTokenRequest, verifyInstallationTokenScope,
  type ResolvedScope,
} from "../src/github/scope";

const verified = <T>(value: T): Evidence<T> => ({ status: "verified", value });
const unavailable = { status: "unavailable", reason: "Not resolved" } as const;
const scope: ResolvedScope = {
  installationId: 1, organizationId: 2, repositoryIds: [3, 4], permissions: { contents: "write" },
};
const response = {
  repository_selection: "selected", repositories: [{ id: 4 }, { id: 3 }], permissions: { contents: "write" },
};
const preapproved = ["contents", "pull_requests", "issues", "actions"];
const mandatory = [
  "workflows", "administration", "organization_administration", "members", "secrets",
  "organization_secrets", "repository_hooks", "organization_hooks", "organization_self_hosted_runners",
];

function decision(value: ResolvedScope) {
  const prepared = prepareInstallationTokenRequest(verified(value));
  if (prepared.status !== "prepared") return prepared;
  const capabilities = prepared.capabilities;
  return evaluatePolicy({
    now: 1,
    request: verified({ id: "request", delegator: "human", workload: "workload", session: "session",
      recipient: "cli", expiresAt: 10, grantExpiresAt: 10, effectiveCapabilities: verified(capabilities) }),
    session: verified({ id: "session", delegator: "human", workload: "workload", recipient: "cli",
      active: true, loginActive: true, expiresAt: 20 }),
    authority: verified({ id: "authority", delegator: "human", active: true, capabilities }),
    policies: verified([{ id: "policy", version: "1", approvalId: "approval", active: true,
      validFrom: 0, validUntil: 20, delegator: "human", principalSet: { kind: "delegator-cli-workloads" }, maxGrantDuration: 15,
      rules: capabilities.map((c) => ({ ...c, effect: "Permit" })) }]),
    mandatoryApproval: prepared.mandatoryApproval,
  });
}

describe("GitHub permission policy table", () => {
  it.each(preapproved)("allows preapproval for %s without adding workflows", (name) => {
    expect(classifyPermission(name)).toBe("preapproved");
    expect(decision({ ...scope, permissions: { [name]: "write" } })).toMatchObject({ decision: "Permit" });
    const prepared = prepareInstallationTokenRequest(verified({ ...scope, permissions: { [name]: "write" } }));
    expect(prepared).toMatchObject({ request: { body: { permissions: { [name]: "write" } } } });
    if (prepared.status === "prepared") expect(prepared.request.body.permissions).not.toHaveProperty("workflows");
  });

  it.each(mandatory)("requires approval for %s even alongside preapproved development rights", (name) => {
    expect(classifyPermission(name)).toBe("mandatory");
    expect(decision({ ...scope, permissions: { contents: "write", [name]: "write" } }))
      .toMatchObject({ status: "evaluated", decision: "RequireApproval" });
    if (name !== "workflows") {
      expect(decision({ ...scope, permissions: { [name]: "read" } })).toMatchObject({ decision: "RequireApproval" });
    }
  });

  it.each(["metadata", "packages", "admin:org", "unknown", "toString", "__proto__"])("denies unsupported %s", (name) => {
    expect(classifyPermission(name)).toBe("unsupported");
    expect(decision({ ...scope, permissions: { contents: "read", [name]: "write" } }))
      .toMatchObject({ status: "rejected", decision: "Deny" });
  });

  it("evaluates organization permissions at organization scope, not repository scope", () => {
    const prepared = prepareInstallationTokenRequest(verified({ ...scope, permissions: { members: "write" } }));
    expect(prepared).toMatchObject({ capabilities: [{ resource: "github:organization:2", operation: "github:members:write" }] });
  });
});

describe("explicit installation token request", () => {
  it("always specifies exact IDs and permissions and copies caller-owned inputs", () => {
    const value = { ...scope, repositoryIds: [3], permissions: { contents: "read" as const } };
    const prepared = prepareInstallationTokenRequest(verified(value));
    expect(prepared).toMatchObject({ request: { installationId: 1, body: { repository_ids: [3], permissions: { contents: "read" } } } });
    value.repositoryIds.push(99);
    value.permissions.contents = "read";
    if (prepared.status === "prepared") expect(prepared.request.body.repository_ids).toEqual([3]);
  });

  it("does not resolve uncertain targets", () => {
    expect(prepareInstallationTokenRequest(unavailable)).toMatchObject({ status: "rejected" });
  });

  it.each([
    { repositoryIds: [] }, { repositoryIds: [0] }, { repositoryIds: [3, 3] },
    { repositoryIds: [Number.MAX_SAFE_INTEGER + 1] }, { installationId: 0 }, { organizationId: NaN },
    { permissions: {} }, { permissions: { workflows: "read" } }, { permissions: { contents: "admin" } },
  ])("rejects empty, invalid or unsupported input %j", (changes) => {
    expect(prepareInstallationTokenRequest(verified({ ...scope, ...changes } as ResolvedScope)))
      .toMatchObject({ status: "rejected" });
  });
});

describe("issuance scope verification (synthetic fixtures, not real GitHub evidence)", () => {
  it("accepts only complete exact scope, independent of order", () => {
    expect(verifyInstallationTokenScope(verified(scope), verified(response))).toEqual({ status: "matched" });
  });

  it.each([
    { repositories: [{ id: 3 }] }, { repositories: [{ id: 3 }, { id: 4 }, { id: 5 }] },
    { repositories: [{ id: 3 }, { id: 5 }] }, { repositories: [{ id: 3 }, { id: 3 }] },
    { repositories: [{ id: "3" }, { id: 4 }] }, { repositories: null }, { repositories: undefined },
    { repository_selection: "all" }, { repository_selection: undefined },
    { permissions: {} }, { permissions: undefined }, { permissions: { contents: "read" } },
    { permissions: { contents: "write", issues: "read" } },
    { permissions: { contents: "write", metadata: "read" } },
    { permissions: { contents: "admin" } },
  ])("rejects excessive, insufficient or uncertain response %j", (changes) => {
    expect(verifyInstallationTokenScope(verified(scope), verified({ ...response, ...changes })))
      .toMatchObject({ status: "rejected" });
  });

  it("rejects write when only read was granted", () => {
    expect(verifyInstallationTokenScope(verified({ ...scope, permissions: { contents: "read" } }), verified(response)))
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
