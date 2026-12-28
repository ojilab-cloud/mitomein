#!/bin/sh
# Builds the inspection against a synthetic SCM and runs its checks, without network access.
# Usage: check.sh <directory containing usr/bin/mono-sgen>. Needs cc.
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
inspection=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unshare -Urn cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$inspection/tests/fake-scm.c"
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" "$@" "$inspection/ServiceTrialSnapshot.cs" \
        "$inspection/ServiceTrialPolicy.cs" "$inspection/../HyperVHostSetupPolicy.cs"
}

# The component alone needs no other reference and has no entry point.
compile -target:library -out:"$work/Inspection.dll"
compile -out:"$work/Checks.exe" "$inspection/tests/InspectionChecks.cs"
echo "<configuration><dllmap dll=\"fake\" target=\"$work/libfake.so\"/><dllmap dll=\"advapi32.dll\" target=\"$work/libfake.so\"/></configuration>" \
    > "$work/Checks.exe.config"
timeout 60 unshare -Urn "$mono" "$work/Checks.exe"
