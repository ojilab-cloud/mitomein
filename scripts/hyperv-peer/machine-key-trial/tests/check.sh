#!/bin/sh
# Builds the trial against a synthetic CNG and runs its checks. Needs gcc.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
trial=$(cd "$(dirname "$0")/.." && pwd)
peer=$(cd "$trial/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" "$@" \
        "$peer/HyperVHostKeyInspection.cs" "$peer/HyperVHostSetupPolicy.cs" "$trial/MachineKeyTrialTarget.cs" \
        "$trial/MachineKeyTrialReport.cs" "$trial/MachineKeyTrial.cs"
}

# The real caller check must compile with the trial; only the checks replace it.
compile -target:library -out:"$work/MachineKeyTrial.dll" "$trial/ElevatedCaller.cs"
compile -out:"$work/Checks.exe" "$trial/tests/SyntheticCaller.cs" "$trial/tests/KeyTrialChecks.cs"
gcc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$trial/tests/fake-pcp.c"
{
    echo "<configuration>"
    for library in fake ncrypt.dll tbs.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo "</configuration>"
} > "$work/Checks.exe.config"
timeout 120 "$mono" "$work/Checks.exe" "$work/MachineKeyTrial.dll"
