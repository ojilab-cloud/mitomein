# Console self-policy API contract

These routes require the existing Console session Cookie for the sole registered Human. They never accept CLI sessions or Workload signatures. No administrator record or manually configured delegation permission is required. An empty or multi-Human registration fails closed; login never enrolls another Human.

## Read

`GET /v1/console/admin` returns 200 with `administratorId`, `now` (Broker Unix seconds), and the arrays `humans`, `administrators`, `delegations`, `policies`, `approvals`, and `actions`.

The route and response field names remain compatible with the Console. `administratorId` is the Human ID, not an administrator basis. `administrators` and `delegations` are always empty. `humans` contains only the registered Human, with `id`, `issuer`, and `subject`.

The remaining arrays use the camelCase fields of `AuthorityState` in `src/store/authority.ts`. Policy `content` and action `payload` are JSON strings. Historical self-policy versions and drafts are included; legacy attribution is not inferred. Drafts have no approval. An active approved Policy requires an unrevoked version and approval with `approvedAt <= now < expiresAt`. Actions are the latest 100 self-policy changes, newest first. State never includes another Human's policies or approvals.

## Mutate

`POST /v1/console/admin/actions` requires `Origin` equal to the Console origin and `Content-Type: application/json`. Every body requires `id`, `kind`, `targetHumanId`, and `targetId`.

- `id` is a fresh 43-character base64url operation ID generated for each form submission. Preserve it and the complete body when the user explicitly retries a failed communication.
- `targetHumanId` must equal the authenticated registered Human ID, including for approval and revocation.
- `targetId` is the new Policy version ID for creation, or the existing version ID for approval or revocation.
- IDs other than operation IDs are nonempty strings of at most 8192 characters.
- Unknown fields are rejected. Actor identity, session and occurrence time are Broker-owned. The compatibility field `actorAdministratorId` is the Human ID.

| kind | Additional fields |
| --- | --- |
| `policy_version_create` | `policy` object; mandatory `expiresAt` |
| `policy_approve` | Mandatory `expiresAt` matching the stored Policy deadline; optional `replacesId` (string or null) |
| `policy_revoke` | None |

Delegation and administrator management actions are not available through this API.

A missing `replacesId` means null. On approval, supply the exact current live approved Policy version ID when replacing. A stale replacement fails atomically. Deadlines are safe integer Unix seconds strictly later than Broker time; no default or maximum lifetime is added.

Policy requires `delegator`, `principalSet`, `validFrom`, `maxGrantDuration`, and `rules`. Only `presetBindings` is optional. Each binding pins a provider, name, positive version, resource and effect. D1 requires all referenced operations in the frozen rules with that exact resource and effect. Independent rules may coexist. Evaluation never resolves a mutable name. `delegator` must equal `targetHumanId`. `principalSet` contains only `kind = delegator-cli-workloads`. `validFrom` is a nonnegative safe integer earlier than `expiresAt`; `maxGrantDuration` is a positive safe integer. Each rule has exactly `resource`, `operation`, and `effect` (`Permit`, `RequireApproval`, or `Deny`). New policies must have at least one rule. Duplicate capability pairs are rejected. Mandatory individual-approval permissions cannot use `Permit`.

GitHub resources are `github:repository:<positive-safe-integer>`, `github:organization:<positive-safe-integer>` or `github:repositories:<organization ID>`. The last selector covers supported repository operations across current and future repositories verified to belong to that organization. It is never an issuance target. Operations are `github:<permission>:<read|write>`. Provider classification and supported levels follow `src/github/scope.ts`; repository and organization permission kinds must match their resource. Unsupported providers fail closed.

The authenticated Console and signed CLI read the latest active sets, live provider levels and pending proposals at `/v1/console/presets` and `/v1/presets` respectively. POST accepts `provider`, `name`, `baseVersion` and `permissions`. Version zero creates a name; updates require the latest version and an empty list archives it permanently. A signed CLI submission can only propose a change for 15 minutes (202); the sole Human must review and save through the Console (201). Neither operation approves a policy. Built-ins are immutable.

Approval creates a policy-scoped `delegation_permissions` projection for the existing Grant references and liveness checks. Its ID and `authority_reference` are `self-policy:<policy version ID>`; its capabilities are exactly the Policy's Permit and RequireApproval rules, excluding Deny. Its deadline equals the approved version's deadline. This is not a separate administrator grant or an assertion of external-service authority; issuance must still verify the Human's current external permissions.

Approval revokes existing delegation projections and, when replacing, the old Policy and approval in the same audited statement. Policy revocation also revokes its approval and derived delegation. Existing Grants cannot acquire or receive credentials after their basis is revoked. A new approval cannot revive an old Grant. Migration 0012 invalidates preexisting delegation permissions and approvals; legacy versions require a newly created version for self-policy approval.

Successful creation returns 201 with `action` (the immutable persisted `AuthorityAction`). An equivalent replay with the same operation ID returns 200 with the same `action`, even from another current Console session of the same Human or after the original deadline. Replay comparison ignores Broker-owned occurrence time and session but includes the actor Human. Reusing the ID with different input returns 409. Clients should refresh GET after success rather than infer current state from an old action.

## Errors

All responses use `Cache-Control: no-store`. Errors use the existing Problem Details format.

- 400: malformed JSON, invalid IDs/content/Policy/deadline, unsupported action, or unknown fields.
- 401: missing, invalid, expired, revoked, or non-Console session Cookie.
- 403: another target Human, failed sole-Human/session check at commit, wrong origin, or mutation guard failure.
- 409: stale replacement, mismatched target/deadline, duplicate version ID, or already approved/revoked target.
- 503: missing dependencies/configuration, invalid Broker clock, or storage failure.

On 401, switch to logged-out state. On 409, refresh state and require a new explicit decision. Do not automatically retry mutations.
