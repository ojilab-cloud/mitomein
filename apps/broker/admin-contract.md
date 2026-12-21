# Console authority API contract

These routes require the existing Console session Cookie. They never accept CLI sessions or Workload signatures as administrator authentication. No administrator is enrolled automatically.

## Read

`GET /v1/console/admin` returns 200 with `administratorId`, `now` (Broker Unix seconds), and the arrays `humans`, `administrators`, `delegations`, `policies`, `approvals`, and `actions`.

The arrays use the camelCase fields of `AuthorityState` in `src/store/authority.ts`. `scope`, `content`, and action `payload` are JSON strings. Basis rows include historical versions. Active delegations have `revokedAt = null` and `expiresAt > now`. An approved Policy also needs an unrevoked approval with `approvedAt <= now < expiresAt`. Drafts have no approval. Actions are the latest 100, newest first. Legacy rows have no inferred creator. Humans have `id`, `issuer`, and `subject`.

## Mutate

`POST /v1/console/admin/actions` requires `Origin` equal to the Console origin and `Content-Type: application/json`. Every body requires `id`, `kind`, `targetHumanId`, and `targetId`.

- `id` is a fresh 43-character base64url operation ID generated for each form submission. Preserve it and the complete body when the user explicitly retries a failed communication.
- `targetHumanId` identifies the registered Human being managed, including for revocation and approval.
- `targetId` is the new basis ID for creation, or the existing basis ID for approval/revocation. New delegation and Policy IDs are nonempty strings; new administrator IDs must be 43-character base64url strings.
- IDs other than operation and new administrator IDs are nonempty strings of at most 8192 characters.
- Unknown fields are rejected. Actor identity, session, administrator basis, and occurrence time are always Broker-owned.

| kind | Additional fields |
| --- | --- |
| `delegation_set` | `capabilities` array; mandatory `expiresAt`; optional `replacesId` (string or null) |
| `delegation_revoke` | None |
| `policy_version_create` | `policy` object; mandatory `expiresAt` |
| `policy_approve` | Mandatory `expiresAt` matching the stored Policy deadline; optional `replacesId` (string or null) |
| `policy_revoke` | None |
| `administrator_grant` | None |
| `administrator_revoke` | None |

A missing `replacesId` means null. Set it to the exact current live delegation ID or approved Policy version ID when replacing. Deadlines are safe integer Unix seconds strictly later than Broker time; no default or maximum lifetime is added.

Capabilities contain exactly `resource` and `operation`. GitHub resources are `github:repository:<positive-safe-integer>` or `github:organization:<positive-safe-integer>`. Operations are `github:<permission>:<read|write>`. Provider classification and supported levels follow `src/github/scope.ts`; repository and organization permission kinds must match their resource. Duplicate capability pairs are rejected.

Policy contains exactly `delegator`, `principalSet`, `validFrom`, `maxGrantDuration`, and `rules`. `delegator` must equal `targetHumanId`. `principalSet` contains only `kind = delegator-cli-workloads`. `validFrom` is a nonnegative safe integer earlier than `expiresAt`; `maxGrantDuration` is a positive safe integer. Each rule has exactly `resource`, `operation`, and `effect` (`Permit`, `RequireApproval`, or `Deny`). Duplicate capability pairs are rejected. Mandatory individual-approval permissions cannot use `Permit`. On approval, every Permit/RequireApproval rule must be within the Human's current delegation authority. Administrators may configure their own delegation and approve their own Policy.

Successful creation returns 201 with `action` (the immutable persisted `AuthorityAction`). An equivalent replay with the same operation ID returns 200 with the same `action`, even from another current Console session of the same administrator. Replay comparison ignores Broker-owned occurrence time and session but includes the actor Human and administrator basis. Reusing the ID with different input returns 409. Clients should refresh GET after success rather than infer the current state from an old action.

## Errors

All responses use `Cache-Control: no-store`. Errors use the existing Problem Details format.

- 400: malformed JSON, invalid IDs/content/capabilities/Policy/deadline, or unknown fields.
- 401: missing, invalid, expired, revoked, or non-Console session Cookie.
- 403: non-administrator, removed administrator, wrong origin, or mutation guard failure.
- 409: stale replacement, out-of-scope approval, mismatched target/deadline, duplicate basis ID, already approved/revoked target, unknown target Human, or attempted removal of the last administrator.
- 503: missing dependencies/configuration, invalid Broker clock, or storage failure.

On 401, switch to logged-out state. On 409, refresh the state and require a new explicit decision. Do not automatically retry mutations.
