#!/bin/sh
# Builds the joined service path against the existing stand-ins and runs its synthetic checks.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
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

compile -target:library -out:"$work/System.Management.dll" "$peer/service-inventory/tests/FakeSystemManagement.cs"
compile -r:"$work/System.Management.dll" -main:JoinChecks -out:"$work/Checks.exe" \
    "$peer/HyperVHostSetupPolicy.cs" "$peer"/service-runtime/*.cs \
    "$peer/service-transport/GuestRegistrationExchange.cs" "$peer/service-transport/HyperVRegistrationSocket.cs" \
    "$peer/service-inventory/RunningVmInventory.cs" "$peer/service-wire/GuestRegistrationObservation.cs" \
    "$peer/service-host/RegistrationWorker.cs" "$peer/service-host/tests/JoinChecks.cs"
cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$peer/service-runtime/tests/fake-windows.c" -lpthread
cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -fno-builtin -shared -fPIC -Wl,-Bsymbolic \
    -o "$work/libwinsock.so" "$peer/service-transport/synthetic-winsock.c"
printf '<configuration>%s%s%s%s</configuration>\n' \
    "<dllmap dll=\"fake\" target=\"$work/libfake.so\"/>" \
    "<dllmap dll=\"advapi32.dll\" target=\"$work/libfake.so\"/>" \
    "<dllmap dll=\"ncrypt.dll\" target=\"$work/libfake.so\"/>" \
    "<dllmap dll=\"Ws2_32.dll\" target=\"$work/libwinsock.so\"/>" > "$work/Checks.exe.config"
timeout 120 "$mono" "$work/Checks.exe"
