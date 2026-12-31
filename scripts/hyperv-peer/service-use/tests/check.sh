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
# All sources of the service. It must build without the listener, the run observer and the signer:
# adding one of them here would let a service issue evidence without an approved run generation.
set -- "$peer/service-uv/WindowsLogon.cs" "$peer/service-uv/LogonReading.cs" "$peer/service-uv/ConsoleLogon.cs" \
    "$peer/service-uv/SessionChangeReceiver.cs" "$peer/service-runtime/ServiceLifecycle.cs" \
    "$peer/service-runtime/SigningWindow.cs" "$peer/service-runtime/StopCode.cs" "$peer/service-runtime/ProviderReachability.cs" \
    "$peer/HyperVHostSetupPolicy.cs" "$peer/service-binding/GuestRuntimeBinding.cs" \
    "$peer/service-use/LogonGeneration.cs" "$peer/service-use/UseSettings.cs" "$peer/service-use/UseServiceHost.cs"
compile -main:UseServiceHost -out:"$work/UseService.exe" "$@" "$peer/service-use/UseServiceIdentity.cs"
# The unconnected parts, with the real identity check and then with the synthetic one.
set -- "$@" "$peer/service-inventory/RunningVmInventory.cs" \
    "$peer/service-transport/GuestRegistrationExchange.cs" "$peer/service-transport/HyperVRegistrationSocket.cs" \
    "$peer/service-wire/GuestRegistrationObservation.cs" "$peer/HyperVHostKeyInspection.cs" \
    "$peer/service-use/UseRequestListener.cs" "$peer/service-use/UseRequestWorker.cs" \
    "$peer/service-use/RunContinuity.cs" "$peer/service-use/HostRunObserver.cs" "$peer/service-use/RuntimeEvidenceSigner.cs"
compile -main:UseServiceHost -r:"$work/System.Management.dll" -out:"$work/Parts.exe" "$@" "$peer/service-use/UseServiceIdentity.cs"
compile -main:UseChecks -r:"$work/System.Management.dll" -out:"$work/Checks.exe" "$@" "$peer/service-use/tests/SyntheticIdentity.cs" \
    "$peer/service-uv/tests/LogonAnswers.cs" "$peer/service-use/tests/UseChecks.cs"
cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$peer/service-uv/tests/fake-logon.c"
cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libscm.so" "$peer/service-runtime/tests/fake-windows.c" -lpthread
cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -fno-builtin -shared -fPIC -Wl,-Bsymbolic \
    -o "$work/libwinsock.so" "$peer/service-transport/synthetic-winsock.c"
{
    echo '<configuration>'
    for entry in StartServiceCtrlDispatcherW RegisterServiceCtrlHandlerExW SetServiceStatus; do
        echo "<dllmap dll=\"advapi32.dll\"><dllentry dll=\"$work/libscm.so\" name=\"$entry\" target=\"$entry\"/></dllmap>"
    done
    for library in scm ncrypt.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libscm.so\"/>"
    done
    for library in fake kernel32.dll advapi32.dll wtsapi32.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo "<dllmap dll=\"Ws2_32.dll\" target=\"$work/libwinsock.so\"/></configuration>"
} > "$work/Checks.exe.config"
timeout 120 unshare -Urn "$mono" "$work/Checks.exe"
# Outside Windows the built service must refuse to run instead of simulating success.
if timeout 30 unshare -Urn "$mono" "$work/UseService.exe"; then
    echo "FAIL service ran outside Windows" >&2
    exit 1
else
    [ $? -eq 2 ] && echo "ok   service refuses to run outside Windows"
fi
