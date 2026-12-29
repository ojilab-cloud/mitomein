#!/bin/sh
# Builds the trial alone, then against the existing stand-ins, and runs its synthetic checks.
# Needs cc and OpenSSL headers. Usage: check.sh <directory containing usr/bin/mono-sgen>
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
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" "$@"
}
# The complete source list of the Windows build.
trial() {
    compile -r:"$work/System.Management.dll" "$@" "$peer/frame-trial/HostTrial.cs" \
        "$peer/service-runtime/ServiceLifecycle.cs" "$peer/service-runtime/SigningWindow.cs" \
        "$peer/service-runtime/StopCode.cs" "$peer/service-runtime/ProviderReachability.cs" \
        "$peer/service-inventory/RunningVmInventory.cs" "$peer/service-wire/GuestRegistrationObservation.cs" \
        "$peer/service-transport/GuestRegistrationExchange.cs" "$peer/service-transport/HyperVRegistrationSocket.cs"
}

compile -target:library -out:"$work/System.Management.dll" "$peer/service-inventory/tests/FakeSystemManagement.cs"
trial -out:"$work/HostTrial.exe"
trial -main:TrialChecks -out:"$work/Checks.exe" "$peer/frame-trial/tests/TrialChecks.cs"
cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libcng.so" "$peer/frame-trial/tests/fake-cng.c" -lcrypto
cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -fno-builtin -shared -fPIC -Wl,-Bsymbolic \
    -o "$work/libwinsock.so" "$peer/frame-trial/tests/fake-winsock.c"
printf '<configuration>%s%s</configuration>\n' \
    "<dllmap dll=\"ncrypt.dll\" target=\"$work/libcng.so\"><dllentry dll=\"$work/libcng.so\" name=\"NCryptFreeObject\" target=\"trial_free\"/></dllmap>" \
    "<dllmap dll=\"Ws2_32.dll\" target=\"$work/libwinsock.so\"/>" > "$work/Checks.exe.config"

# The real entry point, with arguments that it must refuse before any native call.
status=0
output=$("$mono" "$work/HostTrial.exe" 2>&1) || status=$?
[ "$status $output" = "2 trial-arguments-refused" ]
timeout 120 "$mono" "$work/Checks.exe"
