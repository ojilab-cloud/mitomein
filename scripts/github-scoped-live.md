# GitHub App Device Flow live scoped-token proof

This command connects browser authorization, immutable user identity, a single
private repository's Contents read scope, the isolated gh/Git proof from PR #34,
and individual token revocation. It prepares Issue #27; offline tests do not
establish live GitHub compatibility. It is not a Broker integration or a change
to the MVP's authentication design.

## Preconditions and invocation

The operator must separately approve live authorization, enable Device Flow on
the chosen GitHub App, install it on the target account, and provide the client
ID and client secret. This script does not create or change an App, install it,
change roles, or alter existing gh/Git credentials. Do not use `gh auth login`.
Use trusted Node, gh and Git executables and a clean checkout. The commit argument
is operator-supplied metadata, not an attestation.

Run `node scripts/prove-github-scoped-live.mjs` with these nine positional,
non-secret arguments, in order:

1. GitHub App client ID (not App ID).
2. Expected immutable GitHub user ID.
3. Target organization or user account ID.
4. Allowed private repository ID.
5. Installation ID for that account and repository.
6. Allowed private repository as `owner/repository`.
7. A different, excluded private repository as `owner/repository`.
8. A dedicated dry-run branch name (letters, digits, underscores or hyphens).
9. The clean checkout's 40-character lowercase commit SHA.

Supply only the client secret on stdin through an anonymous pipe from the
operator's secret provider. Do not put it in argv, an environment variable, a
shell literal/history entry, a temporary file or a saved JSON configuration.
Interactive stdin is rejected to avoid echoing the secret. An interactive
`/dev/tty` is required separately: the script writes the browser URL and the
short-lived **device user code** there, not to stdout/stderr or the JSON report.
Enter that code at the displayed GitHub URL using the expected account. The
script does not start a browser or require the browser on the same machine.
Do not record the terminal while authorizing. Device user code display is the
necessary human authorization step; tokens and the client secret are never
printed. Device codes, user codes and refresh tokens never enter the report.

Stdout is a sanitized JSON report. Exit status is 0 when all required probes and
cleanup checks pass, 1 for a failed measurement or unknown cleanup outcome, and 2
for invalid invocation or failure before a report can be produced. Tool stderr,
response bodies and exception messages are never forwarded. No token is written
to disk. Only the scoped token reaches the proof child, via GH_TOKEN; the base
token and client secret stay in the orchestrator. The proof child's own gh/Git
children use the isolated environment described in [the proof guide](github-scoped-proof.md).

## What is checked

The command uses GitHub's fixed HTTPS endpoints, refuses redirects, and sets
30-second request timeouts. Device polling respects the server interval, adds
at least five seconds on `slow_down`, and stops at expiry. Other errors and
transport failures are not retried. The script does not refresh tokens.

The base token is used only to check `/user` against the expected ID, establish
that **both** allowed and excluded repositories are accessible and private, and
issue the narrower token. The allowed repository's ID, full name and owner ID
must match the supplied expectations. This prevents a public or inaccessible
excluded repository from being treated as meaningful boundary evidence.

Scoped issuance requests exactly the target ID, one repository ID, and
`contents: read`. Both issuance and independent token-check metadata must match
the expected user and account, selected repository mode, and Contents read.
Only implicit Metadata read is additionally allowed; any other permission is
rejected. The documented scoped-installation response has no installation ID.
The supplied installation ID is bound by querying its repository-list endpoint
**with the scoped token**, requiring exactly one matching private repository
and `total_count: 1`. An extra page/count, wrong ID, owner, name or permission
withholds the token from the proof child and triggers cleanup.

The existing PR #34 command is launched as a separate Node child. Its negative
controls, user identity, gh access to the allowed repository, 404 for the
excluded repository, Git access boundary and temporary bare clone must pass.
For **Contents read**, push `--dry-run` is diagnostic only: both ordinary success
and ordinary nonzero exit are recorded, without requiring write access. An
execution error still fails the measurement. No actual push is performed.
Neither a successful nor a failed dry run proves enforcement of write permission.

Finally, the script deletes the scoped token and the base token individually
with the App's Basic authentication, even after validation or child failure.
For each, it also requires token-check HTTP 404 and `/user` HTTP 401. A 204 alone
is not reported as confirmed rejection. Git access is not retried after revocation;
these rejection checks observe the token-check and REST user endpoints only. SIGINT/SIGTERM abort normal work but
leave cleanup requests a separate timeout. No grant-wide deletion is used, so
other authorizations are not deliberately revoked.

## Limits and evidence

`expires_at` is recorded (including null); no production expiry ceiling is
chosen here. Refresh tokens returned by Device Flow are discarded without
storage or use. This command does not independently test their invalidation.
Parent refresh survival (M2), grant-wide revocation (M4), human role downgrade
(M6), same-name recreation under live changes and natural expiry remain separate
measurements. This run covers immediate individual-token revocation only.

A lost authorization/issuance response can leave an unknown token which cannot
be individually revoked without its value. Such requests are not repeated.
The operator must investigate unsuccessful reports and, if approved separately,
revoke the App authorization in GitHub settings. SIGKILL, host failure or loss of
network can prevent cleanup. No local command can guarantee revocation then.
Normal cleanup is best effort with explicit outcome evidence, not a guarantee.

The process isolation is not an OS sandbox against a malicious executable or
other processes under the same UID. Follow the proof guide's transport-failure
and dry-run interpretation limits. JSON records runtime, commit, expected IDs,
versions, stage outcomes, proof outcomes and revocation checks, not secrets.

## Offline verification

Run `pnpm run test:scoped-proof` to check both the live orchestrator and the proof harness.
The tests use synthetic tokens, a fake GitHub transport, and real dummy gh/Git
children. They check polling, exact scope, metadata mismatches, private targets,
identity, ID/name/owner mismatches, unknown issuance, child failure, cleanup
failure, secret-free reports, isolated child credentials and read-only dry-run
interpretation. Both test files also run in `pnpm run check` and CI.
No real authorization or remote environment change is performed by these tests.

## Official references

Checked on 2026-12-19; REST requests pin API version `2022-11-28`.

- [GitHub App user access token / Device Flow](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app).
- [Create a scoped access token](https://docs.github.com/en/rest/apps/apps#create-a-scoped-access-token).
- [Check and delete an app token](https://docs.github.com/en/rest/apps/oauth-applications).
- [List repositories accessible to the user access token](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-user-access-token).
- [GitHub's official REST OpenAPI description](https://github.com/github/rest-api-description/blob/main/descriptions/api.github.com/api.github.com.json), including the scoped authorization example and nullable scoped-installation shape.
