#!/bin/sh
# Builds the placement as a library, then runs it against the synthetic file system.
# Usage: check.sh <directory containing usr/bin/mono-sgen> [directory containing ITrialHost.cs and TrialPolicy.cs]
set -eu
[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: check.sh <mono-root> [contract-directory]" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
placement=$(cd "$(dirname "$0")/.." && pwd)
contract=$(cd "${2:-$placement/..}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
        "$@" "$placement/../identity/TrialIdentity.cs" "$placement/../../service-trial-inspection/ServiceTrialVerdict.cs" \
        "$placement/../KeyTrialResult.cs" "$contract/ITrialHost.cs" "$contract/TrialPolicy.cs" "$placement"/*.cs
}

compile -target:library -out:"$work/TrialPlacement.dll"
compile -out:"$work/Checks.exe" "$placement/tests/PlacementChecks.cs"
gcc -D_DEFAULT_SOURCE -std=c11 -Wall -Wextra -Werror -fno-builtin -shared -fPIC -Wl,-Bsymbolic -o "$work/libfake.so" "$placement/tests/fake-files.c"
{
    echo '<configuration>'
    for library in fake kernel32.dll ntdll.dll shell32.dll advapi32.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 120 "$mono" "$work/Checks.exe" "$work/TrialPlacement.dll"
