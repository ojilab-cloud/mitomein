# Isolated GitHub scoped-token proof harness

This harness prepares Issue #27's live measurements. It does not issue tokens,
log in to GitHub, change existing authentication, or prove live compatibility
in an offline run. It supports the acceptance checks for operation without
long-lived credentials, rejection outside the delegated scope, and absence of
tokens in logs and persistent authentication files.

## Offline checks

Run `pnpm run test:scoped-proof` from the repository root. The tests launch dummy
gh and Git executables, including a real shell execution of the credential helper.
They need no credentials or network and also run in `pnpm run check` and CI.

For the Device Flow orchestrator that issues, checks and individually revokes
Contents-read tokens, see [the live command guide](github-scoped-live.md).
It invokes this harness as a child, treating push dry run as diagnostic for read-only scope.
Its offline tests also run in `pnpm run test:scoped-proof`.

## Live invocation, in a separately approved task

Run `scripts/prove-github-scoped.mjs` with Node **inside** the command executed
by `mitomein run`. Keep Mitomein's original HOME and runtime configuration;
only the harness's gh and Git children receive the isolated HOME.

The five positional arguments, in order, are:

1. The Grant's allowed private repository as `owner/repository`.
2. A different, out-of-Grant private repository as `owner/repository`.
3. The expected immutable GitHub user ID as a decimal integer.
4. A dedicated branch name for the push dry run, using letters, digits,
   underscores, or hyphens, beginning with a letter or digit.
5. The 40-character lowercase commit SHA of the harness being measured.

The script reads only `GH_TOKEN` from its process environment for authentication.
Do not put a token in an argument, a shell command, an output file, or a config
file. It does not use `gh auth login` or `gh auth setup-git`. Use trusted gh and
Git binaries on PATH, as these programs necessarily receive the credential.
The commit argument is operator-supplied metadata, not an attestation of the
working tree's contents. Record that the checkout is clean before measuring.

The script emits a JSON report with platform, architecture, Node/gh/Git versions,
targets, commit, per-probe results, and limitations. It never forwards raw tool
stdout, stderr, or exception messages, even on failure. Exit codes are 0 for all
implemented probes passing, 1 for a failed probe, and 2 for invalid input or an
incomplete execution. A missing or non-`ghu_` token fails the prefix check and
skips authenticated probes; negative controls still run.

## Isolation and probes

Each invocation creates a private temporary directory with empty HOME,
XDG_CONFIG_HOME, GH_CONFIG_DIR, and working directory. Every gh/Git child gets
an allowlisted environment rather than inherited credentials, Git configuration,
trace flags, proxy settings, or runtime injection options. System/global Git
configuration and interactive authentication are disabled. Existing checkouts,
.netrc, hosts.yml, credential files, and SSH remotes are not used.

Git receives an empty credential-helper entry followed by a helper whose source
contains only a reference to GH_TOKEN. The helper returns credentials for `get`
only and ignores `store`/`erase`; no token value is interpolated into argv or
written into config. All remotes are explicit HTTPS github.com URLs; Git HTTP
redirects are disabled. The clone is bare and temporary, and push always includes
`--dry-run`. The directory is removed on normal return and exceptions. A forced
process kill may leave temporary repository data, but the harness never writes
the token into it. This is process configuration isolation, not an OS sandbox
against a malicious executable or another process running as the same UID.

Negative controls run without GH_TOKEN: gh auth status, gh api user, and Git
ls-remote of the allowed private repository must fail; gh api user must also
report HTTP 401. Authenticated probes check
the user-token prefix, GH_TOKEN source in gh auth status, exact user ID, allowed
gh API HTTP 200, out-of-Grant gh API HTTP 404, allowed Git access, out-of-Grant Git
failure, bare clone, and push dry run to the chosen branch.

## Interpretation limits

Both repositories must independently be confirmed private. The report does not
interpret a generic Git failure as proof of authorization denial: transport
failure can look the same. Execution errors, signals, timeouts, and oversized
output fail probes rather than passing negative controls. No automatic retries
are performed.

A successful push dry run is recorded only as that command's success. It does
not prove Contents write permission, branch-protection checks, or enforcement
of the human's role ceiling. M2–M6 (parent refresh, expiry, revocation, token-check
metadata, and role downgrade) remain separate live measurements. No actual push
or role-changing operation is performed by this harness.
