#!/bin/sh
# Builds the queries as a library, then runs them against fake Windows libraries.
# Usage: check.sh <directory containing usr/bin/mono-sgen> [directory with ITrialHost.cs and TrialPolicy.cs]
set -eu
[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: check.sh <mono-root> [service-trial]" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
preflight=$(cd "$(dirname "$0")/.." && pwd)
contract=$(cd "${2:-$preflight/..}" && pwd)
policy="$preflight/../identity/TrialIdentity.cs"
verdict="$preflight/../../service-trial-inspection/ServiceTrialVerdict.cs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# A copy, so that both builds see the same version while the contract is being edited.
cp "$contract/ITrialHost.cs" "$contract/TrialPolicy.cs" "$work/"
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
        "$@" "$policy" "$verdict" "$preflight/../KeyTrialResult.cs" "$work/ITrialHost.cs" "$preflight"/*.cs
}

compile -target:library -out:"$work/HostPreflight.dll"
compile -out:"$work/Checks.exe" "$work/TrialPolicy.cs" "$preflight/tests/PreflightChecks.cs"
gcc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$preflight/tests/fake-windows.c"
{
    printf '<configuration>'
    for library in fake advapi32.dll ntdll.dll userenv.dll kernel32.dll; do
        printf '<dllmap dll="%s" target="%s"/>' "$library" "$work/libfake.so"
    done
    printf '</configuration>\n'
} > "$work/Checks.exe.config"
timeout 60 "$mono" "$work/Checks.exe" "$work/HostPreflight.dll"
