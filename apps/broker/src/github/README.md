# GitHub scope checks and offline-tested client

`scope.ts` implements permission classification, request preparation, and exact issuance-scope comparison. `resolver.ts` checks explicit D1 bindings and live installation scope with App JWT GETs. Production configuration connects resolution to request and credential routes, and `installation-token.ts` provides issuance and revocation.

## Caller obligations

The trust root is an explicit Human decision in `github_installation_bindings`. Resolution requires an unreleased binding matching both installationId and organizationId, independently of installation detection. Until a binding authorization flow is available, an authorized operator provisions the binding with SQL, identifying the Human and authority reference. A binding creates no delegation authority, Policy or Grant. Each request selects 1–10 unique positive safe-integer repository IDs.

At request time and again before issuance, the resolver validates the request, looks up the binding, and calls `GET https://api.github.com/app/installations/{installationId}` with an App JWT. It requires 200, the expected installation and Organization account ID, no suspension, and sufficient installation permission levels. Redirects, timeouts, exceptions, malformed data and insufficient evidence return unavailable, without retry. A single 10-second deadline covers the entire resolution. Resolution never creates installation tokens, including before approval.

Resolution does not GET individual repositories. GitHub enforces repository membership at issuance. After authorized issuance, the credential route compares the exact repository ID set and permission levels with the Grant, requiring every repository's owner ID to equal the requested organization ID. Missing or mismatched owner IDs withhold the token and trigger revocation. Repository names are not compared. Transfers and reinstallations that change IDs require a new request; an old binding must be explicitly released before a replacement installation can be bound for the same organization. Suspension or deletion stops issuance through live checks without automatically releasing the binding.

The trusted resolver binds the installation and organization using that explicit trust root; issuance and response comparison establish repository scope. Repository IDs must include any incidental repository access for organization permissions. Organization permissions are represented as organization capabilities; selecting repositories does not restrict their organization-wide effect.

Preparation is not authorization. The caller must submit **all** returned capabilities and `mandatoryApproval` to the policy evaluator, preserve the evaluated scope in the Grant, and obtain any required individual approval. A rejected preparation denies the entire request, not just its unsupported permissions. Existing Grant validity, issuance limits, recipient binding, expiry, and revocation checks remain outside this module.

The issuance verifier must receive that exact Grant scope and a complete, trusted response from the corresponding issuance attempt. It compares selected repository IDs and permission levels exactly; the credential route also supplies the expected organization ID, which must match the Grant and every returned repository owner ID. It does not infer omitted fields from the request, union partially successful results, or return token values. Callers must withhold a mismatched token and arrange revocation separately.

## Scheduled installation detection

After bounded storage cleanup, the production scheduled handler loads the App key from its Secrets Store binding and lists `GET /app/installations?per_page=100&page=N` with App JWTs. Modes without an App key Store binding skip detection without outbound requests, including identity-only configurations with a client ID and client secret. Partially configured or unavailable App credentials fail the scheduled invocation after cleanup; legacy Worker secrets are never used.

`installation-sync.ts` buffers and validates every page before writing observations through `GitHubInstallationStore`. Full pages trigger another page even without Link; a next Link must identify the next GitHub page but is never used as the fetch destination. Each page has a 10-second deadline covering authentication, fetch and body reading. The listing is bounded to 1,000 pages; hitting that bound fails without writing. Redirects, failed requests, malformed observations, duplicate IDs, and timeouts also fail without changing the previous snapshot or marking missing rows removed.

A successful listing updates current metadata, clears prior removal markers on observed IDs, and marks absent IDs removed. Conditional writes use the listing's start time rather than its completion time, so older listings cannot overwrite newer observations. A storage error fails the invocation; successfully written observations may remain, but removal marking runs only after every observation write succeeds. Detection never creates or removes Human bindings, creates installation tokens, or participates in authorization.

`installation-sync.test.ts` exercises initial detection, pagination, disappearance and restoration, invalid or incomplete reads, secret-safe failures, and cleanup before configuration failure. Its local workerd test uses real local D1 migrations and a synthetic Secrets Store key to invoke the production scheduled handler with intercepted GitHub requests. `maintenance.test.ts` also exercises production scheduled cleanup without App configuration, records intercepted outbound request URLs, and asserts successful scheduled outcomes and an empty URL list. These are offline checks, not live GitHub or Cloudflare validation.

## Console GitHub identity linking

`user-oauth.ts` implements GitHub App web authorization with state and PKCE S256, code exchange, `GET /user`, and one individual-token revocation attempt. It requests no scope or offline access. Fixed destinations use manual redirects and 30-second timeouts; tokens, authorization codes, client secrets and provider errors are never persisted or logged. Only a 204 confirms revocation; other outcomes remain unknown without retry or grant deletion.

The Console handlers bind each attempt to its initiating Human session and a separate Lax browser cookie. Callback atomically consumes the attempt and clears its verifier before exchanging the code, rechecks the saved session, and compares GitHub's immutable numeric user ID with the operator-owned expected ID. Missing or mismatched expected IDs produce a protected discovery page and rejection audit event. Matching IDs update identity observations only: linking never grants permissions or changes Installation Token issuance. Revocation remains best effort and unknown revocation does not invalidate an otherwise verified identity.

`console-github.test.ts` covers protocol rejection, replay, concurrency, session revocation, identity matching, individual revocation, transient-state cleanup and secret retention with real SQLite. `e2e/github-identity.test.ts` runs the real handlers with local workerd/D1 and intercepted OP/GitHub services, including an eight-callback race. These checks use synthetic values and do not establish live GitHub acceptance or token lifetime. Deployment mode and operator-facing setup are tracked separately.

## Webhook-triggered installation detection

`webhook.ts` verifies HMAC-SHA256 over at most 1 MiB of raw request bytes before interpreting JSON. Its public route only sends bounded metadata to `GITHUB_EVENTS`; it neither writes D1 nor creates bindings. Secrets come exclusively from `GITHUB_WEBHOOK_SECRET_STORE`. See the [deployment contract](../../../../docs/mvp/github-webhook.md) for responses and provisioning.

`installation-events.ts` reads the current installation for each queue message with an App JWT and a fixed GitHub URL. The shared observation parser validates 200 responses, including matching the requested installation ID; 404 marks an existing observation removed. Each read has a 10-second deadline. Configuration, provider and storage failures retry only that message after 60 seconds. Successful persistence precedes ack. Invalid message versions or IDs are acknowledged without requests. Duplicate and reverse-order events never apply event deltas, and older reads cannot overwrite newer observations. The deployment allows five retries with no DLQ; scheduled detection recovers discarded or missing deliveries.

`github-webhook.test.ts` checks the published GitHub HMAC vector, rejected requests, bounded bodies, queue send failures, duplicate/reverse-order events, stale reads, per-message retries and continued processing after failure. Its workerd test sends a signed webhook through a real local Queue consumer into migrated local D1 with synthetic Store secrets and intercepted GitHub responses.

## Deliberate fail-closed limits

- `metadata`, `checks`, and `statuses` are explicit repository capabilities eligible for preapproval at read level only. Write requests are unsupported. Every request containing a repository permission must explicitly include `metadata: read`; missing metadata denies the entire request rather than being added by the Broker. Authority and Policy must cover it like every other capability.
- Unknown permissions are unsupported. There is no implicit-rights exemption: issuance verification compares metadata and all other permissions exactly with the Grant, rejecting unrequested additional rights. Organization-only requests do not automatically acquire metadata; a response adding it is rejected.
- Empty repository selections are unsupported even for organization-only requests. Repository access must remain explicit and verified.
- Missing repository lists or `repository_selection`, all-repository access, malformed levels, and incomplete or unavailable evidence are rejected.
- A write level is not modeled as permission to request separate read capabilities in the provider-independent policy core. Each operation describes the entire GitHub permission level; policies must explicitly cover that operation.
- Workflows requests use the installation API's write level; a read request is unsupported.

## App authentication and provider transport

`config/github.ts` accepts an explicit nonempty client ID and PKCS#8 RSA private key. PKCS#1, malformed keys, and RSA moduli below 2048 bits are rejected. Imported keys are nonextractable and sign only RS256. Configuration has no defaults; invalid configuration returns unavailable rather than exposing key material. The operator must perform any PKCS#1 conversion offline.

App JWTs use the explicit client ID as issuer, an issued-at time 60 seconds before the caller's trusted Unix time, and an expiry 540 seconds after it. The shared JWS profile adds the fixed `github-app` key ID. Live GitHub acceptance of that header remains unverified.

The client requires injected fetch and JWT dependencies. Issuance POSTs only to `https://api.github.com/app/installations/{positive-safe-integer}/access_tokens`; revocation DELETEs only to `https://api.github.com/installation/token`. The API version is fixed at `2022-11-28`. Redirects use manual mode because workerd does not support error mode. Every redirect is classified unknown without a second fetch, forwarding authentication, or retrying. A default 10-second deadline includes reading the issuance response body and aborts timed-out fetches.

Issuance 4xx responses are failed; other unsuccessful responses, exceptions, timeouts, and malformed successful bodies are unknown. A successful body with a token and a valid UTC expiry produces an issued result, not permission to deliver it. Expiry bounds, Grant validity, and exact scope comparison remain caller obligations. Revocation is confirmed only for 204, failed for 4xx, and unknown otherwise. No provider response text or exception is propagated.

`ProviderToken` keeps its value in a private field. JSON, string conversion, and Node inspection return `[REDACTED]`. Explicit `reveal()` is reserved for delivery serialization and the revocation Authorization header. Issued results retain only validated scope fields, not the original response or arbitrary nested provider fields. Unknown permissions and unsupported levels (including write for metadata, checks, and statuses) make scope evidence unavailable and therefore fail closed. Supported read levels are retained for exact Grant comparison; sanitization does not authorize additional permissions. Neither component persists or logs tokens.

The offline `github-app.test.ts` suite uses generated RSA keys and an injected fake that independently verifies JWT signatures, claims, request paths, and the exact prepared body. It checks rejection, unknown outcomes, redirects, deadlines, revocation classification, and secret-safe diagnostics. `github-workerd.test.ts` injects unbound native fetch into the actual client in pinned local workerd, with all outbound traffic intercepted. It verifies successful issuance and revocation and rejects each redirect status without following Location. The client detaches fetch from the dependency object before invocation because native workerd fetch rejects that object as its receiver. No test fixtures are imported by production code.

The Console wire consumer and display-only impact descriptions also recognize the three read-only permissions. Producer/consumer tests cover their repository capability expansion; authorization remains in the Broker. Existing offline request and issuance fixtures explicitly request metadata and include its authority and Policy coverage.

The unit fixtures are synthetic. Passing tests does not establish GitHub enforcement, minimum permissions for a command, completeness of real response fields, implicit rights, or safe Workflow-editing paths. No live installation, App credentials, issuance, or real permission enablement is included.
