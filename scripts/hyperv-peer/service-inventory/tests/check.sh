#!/bin/sh
# Builds the reader against a fake System.Management and runs its synthetic checks.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
inventory=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" "$@"
}

compile -target:library -out:"$work/System.Management.dll" "$inventory/tests/FakeSystemManagement.cs"
compile -r:"$work/System.Management.dll" -out:"$work/Checks.exe" \
    "$inventory/RunningVmInventory.cs" "$inventory/tests/InventoryChecks.cs"
timeout 60 "$mono" "$work/Checks.exe"
