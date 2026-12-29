#!/bin/sh
# Builds TrialManager.exe from the product sources, then runs that very file on a synthetic computer.
# Runs as an ordinary user without any network but the loopback. Needs gcc, unshare and OpenSSL headers.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo "do not run as root" >&2; exit 2; }
if [ "${MANAGER_CHECK_ISOLATED:-}" != yes ]; then
    # The inner namespace gives the caller's own IDs back, so that nothing runs as root.
    MANAGER_CHECK_ISOLATED=yes exec unshare -Urn sh -c \
        'ip link set lo up && exec unshare --user --map-user="$1" --map-group="$2" sh "$3" "$4"' \
        sh "$(id -u)" "$(id -g)" "$0" "$1"
fi
[ "$(ls /sys/class/net 2>/dev/null | wc -l)" -ge 1 ] && [ "$(tail -n +3 /proc/net/dev | grep -cv '^ *lo:')" -eq 0 ] \
    || { echo "the network is not isolated" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
entry=$(cd "$(dirname "$0")/.." && pwd)
trial=$(cd "$entry/.." && pwd)
peer=$(cd "$trial/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" "$@"
}

# fake <prefix> <source> <names that another file wraps or that occur more than once>
fake() {
    prefix=$1 source=$2 renames=
    shift 2
    for name in "$@"; do renames="$renames -D$name=${prefix}_$name"; done
    # The renames contain no blanks of their own.
    gcc -D_DEFAULT_SOURCE -std=c11 -Wall -Wextra -Werror -fno-builtin -fPIC $renames -c -o "$work/$prefix.o" "$source"
}

set -- "$trial/identity/TrialIdentity.cs" "$peer"/service-trial-inspection/*.cs "$trial"/*.cs \
    "$trial"/preflight/*.cs "$trial"/placement/*.cs "$trial"/scm/*.cs "$trial"/join/*.cs \
    "$trial"/signing/shared/*.cs "$trial"/signing/manager/*.cs "$trial/signing/tests/SyntheticKeyTrial.cs"
[ $# -eq 23 ] || { echo "expected the 23 sources of the trial, found $#" >&2; exit 1; }
compile -target:exe -out:"$work/TrialManager.exe" "$@" "$entry"/*.cs
compile -target:exe -out:"$work/Checks.exe" "$entry/tests/ManagerChecks.cs" "$entry/tests/ReceiptChecks.cs"
# The reader for the ordinary caller: none of the parts that change the host or use a key.
compile -target:exe -out:"$work/ReceiptReader.exe" "$trial/receipt-reader/ReceiptReader.cs" "$trial/TrialReceipt.cs" "$trial/KeyTrialResult.cs" \
    "$trial/TrialPolicy.cs" "$trial/ITrialHost.cs" "$trial/placement/FileObject.cs" "$peer/service-trial-inspection/ServiceTrialVerdict.cs"
# The payload has to name the same service as the manager, and neither may name the real one.
compile -target:exe -main:TrialServiceHost -out:"$work/TrialPayload.exe" "$trial/identity/TrialIdentity.cs" "$peer"/service-runtime/*.cs \
    "$peer/service-signer/PlatformHostKey.cs" "$trial"/signing/shared/*.cs "$trial"/signing/service/*.cs "$trial/signing/tests/SyntheticKeyTrial.cs"
for program in TrialManager TrialPayload; do
    tr -d '\000' < "$work/$program.exe" > "$work/$program.text"
    grep -aq MitomeinHyperVTrial418dc0f1 "$work/$program.text" || { echo "$program does not name the trial" >&2; exit 1; }
    ! grep -aq MitomeinHyperVHostEvidence "$work/$program.text" || { echo "$program names the real service" >&2; exit 1; }
done
fake files "$entry/tests/fake-run-files.c" fake_reset fake_plan fake_calls fake_violations fake_open_handles \
    CloseHandle SetFileInformationByHandle
fake scm "$trial/scm/tests/fake-scm.c" fake_reset OpenSCManagerW CloseServiceHandle CloseHandle CreateServiceW StartServiceW
fake start "$entry/tests/fake-start.c"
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
cp "$work/Checks.exe.config" "$work/TrialManager.exe.config"
cp "$work/Checks.exe.config" "$work/ReceiptReader.exe.config"
timeout 300 "$mono" "$work/Checks.exe" "$work/TrialManager.exe" "$work/ReceiptReader.exe"
