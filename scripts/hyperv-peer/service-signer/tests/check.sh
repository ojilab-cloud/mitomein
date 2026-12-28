#!/bin/sh
# Builds both signers against a synthetic CNG and runs its checks. Needs cc and OpenSSL headers.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
peer=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$peer/service-signer/tests/fake-cng.c" -lcrypto
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" "$@" \
        "$peer/HyperVHostKeyInspection.cs" "$peer/HyperVHostSetupPolicy.cs" "$peer/service-runtime/StopCode.cs" \
        "$peer/service-runtime/ServiceLifecycle.cs" "$peer/service-runtime/SigningWindow.cs" \
        "$peer/service-wire/GuestRegistrationObservation.cs" "$peer/service-transport/GuestRegistrationExchange.cs" \
        "$peer/service-transport/HyperVRegistrationSocket.cs" "$peer/service-signer/PlatformHostKey.cs" \
        "$peer/service-signer/HostObservationSigner.cs" "$peer/service-enrollment/HostRegistrationPayload.cs" \
        "$peer/service-enrollment/HostRegistrationSigner.cs"
}

# The real identity check must compile with the signers; only the checks replace it.
compile -target:library -out:"$work/Signer.dll" "$peer/service-runtime/ServiceIdentity.cs"
compile -out:"$work/Checks.exe" "$peer/service-signer/tests/SyntheticIdentity.cs" "$peer/service-signer/tests/SyntheticHostKey.cs" \
    "$peer/service-signer/tests/SyntheticLifecycle.cs" "$peer/service-signer/tests/SignerChecks.cs"
{
    echo '<configuration>'
    for library in fake ncrypt.dll bcrypt.dll tbs.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 120 "$mono" "$work/Checks.exe"
