# Producer and Console constraint comparison

This comparison covers the actual request producer (`http/requests.ts`, `domain/request-content.ts`, `github/scope.ts`), the Console handler (`http/console-requests.ts`, `github/impact.ts`), and the independent Console parser (`requests/model.ts`). It concerns individually reviewable requests, not Deny or failed content. The Broker remains the authorization boundary.

| Field | Producer constraint | Console constraint and compatibility |
| --- | --- | --- |
| Detail members | Content, hash, state, individual Decision, impacts, resolution time | Exactly those six members; unknown members rejected |
| `content.schema` and members | Original `mitomein-request-content-v1`, including submission and structured capabilities | Same exact schema and members; no projection or renamed fields |
| `content.requestId` | Deterministic 43-character base64url SHA-256 | Nonempty well-formed string; API detail also checks the requested ID. No narrower length ceiling |
| `workload`, `delegator`, `recipient` | Bound to authenticated registered session/Human IDs; no producer length ceiling | Nonempty well-formed strings, without the former arbitrary 8,192-character ceiling. Broker independently checks owner/session binding |
| `intent`, `environment` | Nonempty well-formed strings of at most 2,000 UTF-16 code units | Identical limits; displayed as self-report, not authorization facts |
| Verified GitHub members | Exactly installation, organization, repositories, permissions in resolved scope | Exactly those members; unresolved scope cannot be an individual approval |
| Installation and organization IDs | Positive safe integers | Identical numeric constraint |
| Repository IDs | Nonempty array of distinct positive safe integers; no producer count ceiling | Same constraints; no unrelated generic 1,000-element ceiling |
| Verified permissions | Nonempty supported permission map, read/write levels; Workflows only write | Same supported names and levels, including Workflows restriction |
| Capability count | One per repository for each repository permission, plus one per organization permission | Bound derived from that exact validated expansion, rather than a fixed generic limit |
| Capability members and values | Resource/operation objects generated from the verified scope | Exactly resource/operation; every expected pair present exactly once; unsupported, duplicate, missing or extra pairs rejected. Original order retained |
| Approval and Grant deadlines | Positive safe integer sums of nonnegative server time and positive configured/requested duration | Positive safe integers; no smaller maximum introduced |
| `maxIssuances` | Explicit positive safe integer; mandatory approval uses one | Positive safe integer, unchanged |
| `providerMaxDurationSeconds` | Exactly 3,600 | Exactly 3,600 |
| Submission members | Exactly retry key, intent, environment, submitted GitHub scope, Grant duration | Same exact shape; parsed but never displayed as verified facts |
| Submission retry key | Nonempty well-formed string, at most 256 code units, no NUL | Identical constraints |
| Submission intent/environment | Nonempty well-formed strings, at most 2,000 code units | Identical constraints |
| Submitted GitHub IDs/repositories | Positive safe IDs; nonempty distinct repository IDs; no count ceiling | Identical constraints, independently of resolved scope |
| Submitted permission names | Nonempty well-formed names, at most 100 code units; not necessarily supported names or identifier syntax | Same constraints. This is intentionally distinct from verified permissions: a resolver may return a different verified scope |
| Submitted permission levels | Read or write | Identical constraints |
| Submitted Grant duration | Positive safe integer, checked against configured limits by producer | Positive safe integer; Console does not invent a different duration limit |
| `contentHash` | SHA-256 of original canonical content, 43-character base64url | Exactly that lexical form; sent unchanged. Producer/consumer regressions recompute it over parsed original content |
| `decision` | Only evaluated Require Approval exposed to Console | Exactly `require_approval` |
| `state` | Pending, approved, rejected, cancelled, expired; effective expiry projected at the deadline | Same five string literals; arrays/coercions rejected |
| `resolvedAt` | Null while pending; otherwise nonnegative safe Unix seconds, including zero | Same null/state consistency and nonnegative safe integer constraint; the former positive-only mismatch is fixed |
| `impacts` | Deterministic strings; one per supported permission, plus an organization-scope warning where applicable | String array bounded by twice the verified permission count; no producer text is truncated |
| List members | Exactly requests and next cursor | Same exact shape |
| List page count | SQL limit with at most 100 returned detail objects | At most 100 strictly parsed detail objects; duplicate IDs rejected |
| `nextCursor` | Null at end; otherwise generated base64url position for the same state | Null or nonempty base64url string of at most 2,048 characters; nonterminal pages require 100 records. API rejects non-advancing cursors |

## Regression evidence

`apps/broker/test/console-wire.test.ts` invokes the real request producer, scope expansion, Policy evaluator, persistence, Console handlers, exported parsers and API. It covers 334 and 1,001 repositories with three repository permissions (1,002 and 3,003 capabilities), every supported permission and level, organization-versus-repository expansion, maximum self-report lengths, arbitrary valid submitted permission names, large identities, maximum safe numeric IDs, minimum duration, and resolution at Unix time zero. Parsed content hashes remain equal to the original producer hashes.

Console negative tests retain strict shape, text, numeric and state validation and add missing/duplicate/out-of-scope capabilities, unsupported verified permissions, invalid submission lengths and names, invalid retry keys, and invalid resolution times. Existing pagination tests traverse 1,000 and 1,001 requests without truncation.
