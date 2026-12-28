#!/bin/sh
# Builds the flow alone as a library, then runs it against the in-memory host.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
trial=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
        "$@" "$trial/../HyperVHostSetupPolicy.cs" "$trial/../service-trial-inspection/ServiceTrialVerdict.cs" "$trial"/*.cs
}

compile -target:library -out:"$work/ServiceTrial.dll"
compile -out:"$work/Checks.exe" "$trial"/tests/*.cs
timeout 120 "$mono" "$work/Checks.exe" "$work/ServiceTrial.dll"
