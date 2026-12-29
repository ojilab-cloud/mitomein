#!/bin/sh
# Builds RemovalProbe.exe, then runs the same sources on a synthetic file system.
# Runs as an ordinary user without any network but the loopback. Needs gcc and unshare.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo "do not run as root" >&2; exit 2; }
if [ "${PROBE_CHECK_ISOLATED:-}" != yes ]; then
    # The inner namespace gives the caller's own IDs back, so that nothing runs as root.
    PROBE_CHECK_ISOLATED=yes exec unshare -Urn sh -c \
        'ip link set lo up && exec unshare --user --map-user="$1" --map-group="$2" sh "$3" "$4"' \
        sh "$(id -u)" "$(id -g)" "$0" "$1"
fi
[ "$(tail -n +3 /proc/net/dev | grep -cv '^ *lo:')" -eq 0 ] || { echo "the network is not isolated" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
probe=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" "$@" \
        "$probe/RemovalProbe.cs" "$probe/../FileObject.cs" "$probe/../../KeyTrialResult.cs" "$probe/../../ITrialHost.cs" "$probe/../../TrialPolicy.cs" \
        "$probe/../../../service-trial-inspection/ServiceTrialVerdict.cs"
}

compile -target:exe -out:"$work/RemovalProbe.exe"
compile -target:exe -main:RemovalChecks -out:"$work/Checks.exe" "$probe/tests/RemovalChecks.cs"
gcc -D_DEFAULT_SOURCE -std=c11 -Wall -Wextra -Werror -fno-builtin -shared -fPIC -Wl,-Bsymbolic -o "$work/libfake.so" "$probe/tests/fake-removal.c"
{
    echo '<configuration>'
    for library in fake kernel32.dll ntdll.dll shell32.dll advapi32.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 120 "$mono" "$work/Checks.exe"
# The real entry point has to refuse any input before it touches a file.
code=0
"$mono" "$work/RemovalProbe.exe" anything 2> "$work/refusal" || code=$?
[ "$code" -eq 2 ] && [ "$(cat "$work/refusal")" = refused ] || { echo "FAIL an argument is not refused" >&2; exit 1; }
echo "ok   an argument is refused"
# Without one it gets past the check of the user, and then refuses a folder that is not on a Windows drive.
code=0
"$mono" "$work/RemovalProbe.exe" > "$work/output" 2> "$work/refusal" || code=$?
[ "$code" -eq 2 ] && [ ! -s "$work/refusal" ] && grep -q '^stage=1 detail=1 ' "$work/output" \
    || { echo "FAIL an ordinary user is refused" >&2; exit 1; }
echo "ok   an ordinary user is not refused"
