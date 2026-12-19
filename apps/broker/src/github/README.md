# GitHub scope checks and offline-tested client

`scope.ts` implements the classification in `docs/mvp/permissions.md`, request preparation, and exact issuance-scope comparison. It performs no network requests. `app-auth.ts` and `installation-token.ts` provide injectable App authentication, issuance, and revocation components; they are not connected to a Broker route.

## Caller obligations

A trusted target resolver must bind the installation, organization, and repository IDs before supplying verified scope evidence. Repository IDs must include any incidental repository access for organization permissions. Organization permissions are represented as organization capabilities; selecting repositories does not restrict their organization-wide effect.

Preparation is not authorization. The caller must submit **all** returned capabilities and `mandatoryApproval` to the policy evaluator, preserve the evaluated scope in the Grant, and obtain any required individual approval. A rejected preparation denies the entire request, not just its unsupported permissions. Existing Grant validity, issuance limits, recipient binding, expiry, and revocation checks remain outside this module.

The issuance verifier must receive that exact Grant scope and a complete, trusted response from the corresponding issuance attempt. It compares selected repository IDs and permission levels exactly. It does not infer omitted fields from the request, union partially successful results, or return token values. Callers must withhold a mismatched token and arrange revocation separately.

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
