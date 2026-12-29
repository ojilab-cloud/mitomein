#!/bin/sh
# Builds the joined trial as a library, then runs it on one synthetic computer made of the
# synthetic libraries of its parts. No network access. Needs gcc and OpenSSL headers.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
join=$(cd "$(dirname "$0")/.." && pwd)
trial=$(cd "$join/.." && pwd)
peer=$(cd "$trial/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
        "$@" "$trial/identity/TrialIdentity.cs" "$peer"/service-trial-inspection/*.cs "$trial"/*.cs \
        "$trial"/preflight/*.cs "$trial"/placement/*.cs "$trial"/scm/*.cs "$join"/*.cs \
        "$trial"/signing/shared/*.cs "$trial"/signing/manager/*.cs "$trial/signing/tests/SyntheticKeyTrial.cs"
}

# fake <prefix> <source> <names that fake-host.c wraps or that occur more than once>
# fake-host.c includes the third library itself.
fake() {
    prefix=$1 source=$2 renames=
    shift 2
    for name in "$@"; do renames="$renames -D$name=${prefix}_$name"; done
    # The renames contain no blanks of their own.
    gcc -D_DEFAULT_SOURCE -std=c11 -Wall -Wextra -Werror -fno-builtin -fPIC $renames -c -o "$work/$prefix.o" "$source"
}

compile -target:library -out:"$work/Trial.dll"
compile -out:"$work/Checks.exe" "$join/tests/JoinChecks.cs"
fake files "$trial/placement/tests/fake-files.c" fake_reset fake_plan fake_calls fake_violations fake_open_handles \
    CloseHandle SetFileInformationByHandle
fake scm "$trial/scm/tests/fake-scm.c" fake_reset OpenSCManagerW CloseServiceHandle CloseHandle CreateServiceW StartServiceW
fake host "$join/tests/fake-host.c"
fake pipe "$trial/signing/tests/fake-pipe.c"
fake cng "$peer/service-signer/tests/fake-cng.c" fake_reset fake_open_handles fake_bad_calls
gcc -shared -Wl,-Bsymbolic -o "$work/libfake.so" "$work"/*.o -lcrypto
{
    echo '<configuration>'
    for library in fake advapi32.dll kernel32.dll ntdll.dll shell32.dll userenv.dll bcrypt.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 300 unshare -Urn "$mono" "$work/Checks.exe" "$work/Trial.dll"
