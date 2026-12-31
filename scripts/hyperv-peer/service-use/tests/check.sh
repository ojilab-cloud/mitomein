#!/bin/sh
# Builds the use-time path against the existing stand-ins, without network access.
# Usage: check.sh <directory containing usr/bin/mono-sgen>. Needs cc.
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
peer=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" "$@"
}

compile -target:library -out:"$work/System.Management.dll" "$peer/service-inventory/tests/FakeSystemManagement.cs"
# The sources a service would contain; the checks swap only the identity.
set -- "$peer/service-binding/GuestRuntimeBinding.cs" "$peer/service-inventory/RunningVmInventory.cs" \
    "$peer/service-transport/GuestRegistrationExchange.cs" "$peer/service-transport/HyperVRegistrationSocket.cs" \
    "$peer/service-wire/GuestRegistrationObservation.cs" \
    "$peer/service-uv/WindowsLogon.cs" "$peer/service-uv/LogonReading.cs" "$peer/service-uv/ConsoleLogon.cs" \
    "$peer/service-use/UseRequestListener.cs" "$peer/service-use/UseRequestAttempt.cs" \
    "$peer/service-use/RunContinuity.cs" "$peer/service-use/HostRunObserver.cs"
compile -target:library -r:"$work/System.Management.dll" -out:"$work/Use.dll" "$@" \
    "$peer/HyperVHostSetupPolicy.cs" "$peer/service-use/UseServiceIdentity.cs"
compile -r:"$work/System.Management.dll" -out:"$work/Checks.exe" "$@" "$peer/service-use/tests/SyntheticIdentity.cs" \
    "$peer/service-uv/tests/LogonAnswers.cs" "$peer/service-use/tests/UseChecks.cs"
cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$peer/service-uv/tests/fake-logon.c"
cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -fno-builtin -shared -fPIC -Wl,-Bsymbolic \
    -o "$work/libwinsock.so" "$peer/service-transport/synthetic-winsock.c"
{
    echo '<configuration>'
    for library in fake kernel32.dll advapi32.dll wtsapi32.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo "<dllmap dll=\"Ws2_32.dll\" target=\"$work/libwinsock.so\"/></configuration>"
} > "$work/Checks.exe.config"
timeout 120 unshare -Urn "$mono" "$work/Checks.exe"
