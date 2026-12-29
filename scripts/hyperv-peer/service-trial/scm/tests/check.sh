#!/bin/sh
# Builds the adapter with the flow and the inspection, then runs it against a synthetic SCM
# without network access. Needs cc.
# Usage: check.sh <mono-root> [<service-trial> [<service-trial-inspection>]]
# The last two are only read and default to this checkout.
set -eu
[ $# -ge 1 ] && [ $# -le 3 ] || { echo "usage: check.sh <mono-root> [<service-trial> [<service-trial-inspection>]]" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
scm=$(cd "$(dirname "$0")/.." && pwd)
trial=$(cd "${2:-$scm/..}" && pwd)
inspection=$(cd "${3:-$scm/../../service-trial-inspection}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
        "$@" "$scm"/*.cs "$trial"/*.cs "$inspection"/*.cs "$scm/../../HyperVHostSetupPolicy.cs"
}

unshare -Urn cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$scm/tests/fake-scm.c"
compile -target:library -out:"$work/Adapter.dll"
compile -out:"$work/Checks.exe" "$scm/tests/ScmChecks.cs"
{
    echo '<configuration>'
    for library in fake advapi32.dll kernel32.dll; do echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"; done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 120 unshare -Urn "$mono" "$work/Checks.exe" "$work/Adapter.dll"
