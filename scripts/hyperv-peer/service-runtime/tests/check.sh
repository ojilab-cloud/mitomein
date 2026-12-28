#!/bin/sh
# Builds the prototype and runs its synthetic checks with an extracted Mono tree.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
runtime=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" "$@"
}

compile -out:"$work/ServiceRuntime.exe" "$runtime/../HyperVHostSetupPolicy.cs" "$runtime"/*.cs
compile -out:"$work/Checks.exe" -main:RuntimeChecks "$runtime/../HyperVHostSetupPolicy.cs" "$runtime"/*.cs "$runtime/tests/RuntimeChecks.cs"
gcc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$runtime/tests/fake-windows.c" -lpthread
printf '<configuration>%s%s%s</configuration>\n' \
    "<dllmap dll=\"fake\" target=\"$work/libfake.so\"/>" \
    "<dllmap dll=\"advapi32.dll\" target=\"$work/libfake.so\"/>" \
    "<dllmap dll=\"ncrypt.dll\" target=\"$work/libfake.so\"/>" > "$work/Checks.exe.config"
timeout 120 "$mono" "$work/Checks.exe" "$work/ServiceRuntime.exe"
# Outside Windows the built service must refuse to run instead of simulating success.
if timeout 30 "$mono" "$work/ServiceRuntime.exe"; then
    echo "FAIL service ran outside Windows" >&2
    exit 1
else
    [ $? -eq 2 ] && echo "ok   service refuses to run outside Windows"
fi
