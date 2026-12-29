#!/bin/sh
# Compares the copies that the trial is built with to the product sources. Runs none of them.
# Usage: check.sh [ignored]
set -eu
trial=$(cd "$(dirname "$0")/../.." && pwd)
peer=$(cd "$trial/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL $1" >&2; exit 1; }

# Everything but the comment above the class and the name of the service has to be the same.
code() { awk '/^public static class/ { body = 1 } body || /^using / || /^\[/' "$1"; }
code "$peer/HyperVHostSetupPolicy.cs" > "$work/product"
code "$trial/identity/TrialIdentity.cs" > "$work/trial"
grep -q RequireCandidateKeyDescriptor "$work/product" || fail "the policy was not found"
[ "$(grep -c '"MitomeinHyperVHostEvidence"' "$work/product")" -eq 1 ] || fail "the name is not in one place"
sed 's/"MitomeinHyperVHostEvidence"/"MitomeinHyperVTrial418dc0f1"/' "$work/product" | cmp - "$work/trial" \
    || fail "TrialIdentity.cs differs from HyperVHostSetupPolicy.cs"

# The members that PlatformHostKey uses. Each is taken from its first line to the end of its block.
member() { awk -v start="$2" 'index($0, start) == 5 { found = 1 } found { print } found && (/^    }/ || /^    [^ ].*;$/) { exit }' "$1"; }
for start in 'public const string ProviderName' 'public struct TpmDeviceInfo' 'public static byte[] PublicPointFromBlob' \
    'public static string FingerprintFromBlob'; do
    member "$peer/HyperVHostKeyInspection.cs" "$start" > "$work/product"
    member "$trial/signing/service/TrialKeyTypes.cs" "$start" > "$work/trial"
    [ -s "$work/product" ] || fail "not found: $start"
    cmp "$work/product" "$work/trial" || fail "the copy differs: $start"
done

# The trial service keeps the limits that the flow of the trial waits for.
for limit in ProviderLimit StopLimit SigningLimit; do
    grep -h "TimeSpan $limit =" "$peer/service-runtime/ServiceHost.cs" > "$work/product"
    grep -h "TimeSpan $limit =" "$trial/signing/service/TrialServiceHost.cs" | cmp - "$work/product" || fail "the limit differs: $limit"
done
# The entry runs on Windows only. It has to pass the check of the account and the limits on.
grep -q "Dispatch(CheckAccount, TrialKeyWorker.Serve, Abandon, ProviderLimit, StopLimit, SigningLimit)" \
    "$trial/signing/service/TrialServiceHost.cs" || fail "the entry of the service changed"
echo copies-match
