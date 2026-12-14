# Console request wire fixture

`pending.json` is a complete `GET /v1/console/requests/{id}` response for an individual approval. Successful decisions and conflicts return the same detail profile, with the current state and resolution time.

The Broker test checks the fixture against its actual handler output and the Console's strict parser. It also exercises the Console API client against the handlers, including approval, stale retries, and resolved history. The [field constraint comparison](constraints.md) records producer/consumer limits and the actual producer-to-consumer regression coverage.

## Original content and hash

The `content` object is the original stored `mitomein-request-content-v1` representation, including capability resource/operation objects, `maxIssuances`, `providerMaxDurationSeconds`, and the retry `submission`. `contentHash` binds that complete original content. The Console parses the submission but does not display it, and sends the received hash unchanged when deciding. Distinct display projections must not reuse this schema identifier.

Impacts are explanatory text derived from verified GitHub permissions. They are not authorization evidence and are not included in the content hash. A pending request whose approval deadline has passed is displayed as expired with that deadline as its resolution time; the store independently rejects late decisions.

## Bounded lists

`GET /v1/console/requests?state=pending|resolved` returns an object with exactly `requests` and `nextCursor`. Each page contains at most 100 detail objects. `nextCursor` is null on the final page; otherwise, the client passes it unchanged as the `cursor` query parameter with the same state. Empty, malformed, duplicate, and wrong-state cursors are rejected with 400. The cursor is a position, not an authorization credential; ownership and authentication are rechecked on every page.

The ordering is descending creation time, then descending request ID. The cursor seeks after the last returned pair, so equal timestamps do not skip records and newer insertions do not shift subsequent pages. SQL applies ownership, state, cursor position, and the page bound before details are materialized. Pending records whose approval deadline has passed belong to resolved history.

The Console displays one page at a time with a next-page control. Its pending/history navigation starts again from the newest page. Lists reflect live state rather than a snapshot: requests can move from pending to resolved while browsing, and refreshing starts a new traversal. No older history is silently truncated.

Tests traverse all pages for 1,000 and 1,001 records through the actual Console API, both before and at the approval deadline, and check uniqueness, ordering, bounds, and original-content hashes.

The fixture contains only synthetic identifiers and no credentials. HTTP routes, login/session configuration, real GitHub scope resolution, deployment, and live-device verification are outside this slice.
