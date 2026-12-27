# Console overview and token inventory API

[Delegation management API](admin-contract.md)

## Authentication and transport

`GET /v1/console/overview` and `GET /v1/console/tokens` require the existing unambiguous HttpOnly Console session cookie and the configured Console origin. The session must be current and belong to the sole registered Human. Neither route accepts query parameters. Responses use `Cache-Control: no-store`; timestamps are Unix seconds.

These routes are read-only. They do not persist request expiry, issue or revoke credentials, call GitHub, or infer authorization from audit records. Missing dependencies or storage/validation failures return a generic 503, invalid authentication returns 401, another origin returns 403, and query parameters return 400. Unsupported methods return 405.

## Overview

The overview object contains exactly `now`, `requests`, and `tokens`.

`requests` contains at most five individual approval requests belonging to the Human's original CLI sessions, ordered by creation time descending and then ID descending. Only evaluated `require_approval` Decisions are included, regardless of the request's current state. Each item contains exactly `id`, `intent`, `state`, and `createdAt`. An unresolved request past its approval deadline is projected as `expired` without writing to the database. Intent is the workload's original statement, not a verified provider fact.

`tokens` contains exactly `count`, `uncertain`, and `nextExpiry`:

- `count` counts delivered, unexpired provider tokens for which no revocation was requested.
- `uncertain` counts all other possibly existing, not confirmed revoked credentials: pending claims, unknown issuance results, issued but undelivered/withheld credentials, and delivered credentials with requested, failed, or unknown revocation.
- `nextExpiry` is the earliest recorded provider expiry among the tokens in `count`, or null when `count` is zero.

## Token inventory

The inventory object contains exactly `now` and `tokens`. Items are ordered by `issuedAt` descending and then ID descending. Each item contains exactly these fields:

| Field | Meaning |
| --- | --- |
| `id` | Issuance ID, never token material or a token hash |
| `requestId` | Original permission request ID |
| `intent` | Workload's original intent |
| `repositoryIds` | Original hash-bound Grant/request repository IDs |
| `permissions` | Original hash-bound Grant/request permissions, with `read` or `write` values |
| `issuedAt` | Recorded provider result time, or claim time if no provider result exists |
| `expiresAt` | Recorded provider expiry, or null when not confirmed |
| `status` | `active` for the overview's `count` category, otherwise `uncertain` |

For uncertain entries, the original scope is not proof of an actual provider credential's scope. In particular, a withheld scope-mismatch result is not presented as a verified matching credential. An `active` entry records the Broker's delivery transition, not proof that the network recipient received it or that GitHub has just accepted it.

The inventory omits failed issuance, confirmed revocation, and entries whose possible provider lifetime has ended. Confirmed issued/delivered credentials use their recorded provider expiry. Unknown issuance remains visible until strictly before `provider_result_at + 3600`; its `expiresAt` remains null because this is an uncertainty bound, not a confirmed expiry. A claim without a provider result has no safe expiry bound and remains uncertain indefinitely: the claim timestamp does not establish when a delayed provider call occurred.

Grant, policy, CLI session and workload session expiry or revocation never remove an otherwise possibly live provider token. These local changes stop new issuance but do not prove provider revocation. Ownership remains derived from the original CLI session rather than shared policies or self-reported content. No credential material, acquisition identifiers, session identifiers, audit records, or full request content are returned.

## Lightweight navigation probe

`HEAD /v1/console/delegation` applies the same configuration, origin, query, current Cookie-session and sole-Human checks as `GET /v1/console/delegation`. It returns 200 on success and the same rejection status otherwise, with no response body in either case. It does not read the delegation catalog or perform permission discovery. Existing GET and POST contracts are unchanged.

## Local evidence

`test/console-overview.test.ts` executes the production handlers with original migrations on node:sqlite, including state categories, minimum expiry, strict expiry boundaries, projected request expiry, duplicate/revoked/expired cookies, privacy, configuration failures, and the lightweight HEAD probe.

`test/console-overview-workerd.test.ts` runs the production handlers with local workerd/D1 and intercepted outbound traffic. It verifies CTE aggregation and projections, provider lifetime boundaries after CLI revocation, cookie rejection, HEAD responses, and unchanged audit rows during reads. No provider calls, deployment, real GitHub credentials, remote D1, or live revocation are involved.
