#!/bin/sh
# Builds the component with synthetic logons, clocks and answers, without network access.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
uv=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"
unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
    -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
    -out:"$work/Checks.exe" "$uv/SessionUserVerification.cs" "$uv/tests/UvChecks.cs"
timeout 60 unshare -Urn "$mono" "$work/Checks.exe"
