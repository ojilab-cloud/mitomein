# Console request wire fixture

`pending.json` is a complete `GET /v1/console/requests/{id}` response for an individual approval. It contains only synthetic identifiers and no credentials.

Broker and Console tests read this file to check the actual handler output against the Console's strict parser.

## Where the contract lives

| Topic | Source of truth |
| --- | --- |
| Detail profile, original content and hash, impacts, expiry projection | [Request API contract](../../docs/contracts/console/requests.html) |
| Bounded lists and cursors | [Request lists](../../docs/contracts/console/requests.html#request-lists) |
| Producer and Console field constraints | [Field constraints](../../docs/contracts/console/requests.html#field-constraints) |
| Regression coverage and what it does not cover | [Request wire verification](../../docs/verification/console/index.html#request-wire) |

Do not restate the contract here. Update the linked documents and this fixture together when the wire format changes.
