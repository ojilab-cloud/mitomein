#!/bin/sh
# Compiles both programs of the trial from exactly their product sources and runs neither. Then
# runs the real key part, the channel of the manager and the service end against each other.
# No network access. Needs gcc and OpenSSL headers.
# Usage: check-real-key.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check-real-key.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
signing=$(cd "$(dirname "$0")/.." && pwd)
trial=$(cd "$signing/.." && pwd)
peer=$(cd "$trial/.." && pwd)
key=$peer/machine-key-trial
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"
fail() { echo "FAIL $1" >&2; exit 1; }

compile() {
    "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror -target:exe \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" "$@"
}
has() { grep -aqF "$2" "$work/$1.text"; }

set -- "$trial/identity/TrialIdentity.cs" "$peer"/service-trial-inspection/*.cs "$trial"/*.cs "$trial"/preflight/*.cs \
    "$trial"/placement/*.cs "$trial"/scm/*.cs "$trial"/join/*.cs "$signing"/shared/*.cs "$signing"/manager/*.cs \
    "$trial"/entry/*.cs "$peer/HyperVHostKeyInspection.cs" "$key"/*.cs
[ $# -eq 30 ] || fail "expected the 30 sources of the manager, found $#"
compile -out:"$work/TrialManager.exe" "$@"
# HyperVHostKeyInspection.cs brings the name of the operational key into the manager, in a reader
# that the trial never calls. No other source may name that key or use the reader.
for source; do
    [ "$source" != "$peer/HyperVHostKeyInspection.cs" ] || continue
    ! grep -HnE 'HyperV\.HostEvidence|HyperVHostKeyInspection\.(KeyName|Inspection|InspectDedicatedMachineKey)|using static' "$source" \
        || fail "the manager can reach the operational key"
done
set -- "$trial/identity/TrialIdentity.cs" "$peer"/service-runtime/*.cs "$peer/service-signer/PlatformHostKey.cs" \
    "$signing"/shared/*.cs "$signing"/service/*.cs "$key/MachineKeyTrialTarget.cs"
[ $# -eq 16 ] || fail "expected the 16 sources of the service, found $#"
compile -main:TrialServiceHost -out:"$work/TrialPayload.exe" "$@"
for program in TrialManager TrialPayload; do
    tr -d '\000' < "$work/$program.exe" > "$work/$program.text"
    for name in MitomeinHyperVTrial418dc0f1 Mitomein.Trial.MachineKey.56c963c5-9265-43ab-9d53-6b2ef209d3cc; do
        has $program "$name" || fail "$program does not name $name"
    done
    ! has $program MitomeinHyperVHostEvidence || fail "$program names the operational service"
done
! has TrialPayload Mitomein.HyperV.HostEvidence || fail "the service names the operational key"
has TrialManager NCryptDeleteKey || fail "the manager lacks the key part"
for name in NCryptCreatePersistedKey NCryptFinalizeKey NCryptSetProperty NCryptDeleteKey; do
    ! has TrialPayload $name || fail "the service can call $name"
done
echo "compiled manager=30 service=16"

# Replaced are the native calls, the check for elevation, and what asks Windows about the service:
# its account and its lifecycle reports. TrialKeyTypes.cs stands for HyperVHostKeyInspection.cs on
# both sides, because one program cannot hold both; identity/tests/check.sh compares them.
compile -main:RealKeyChecks -out:"$work/Checks.exe" \
    "$peer/service-runtime/StopCode.cs" "$peer/service-runtime/ServiceLifecycle.cs" "$peer/service-runtime/SigningWindow.cs" \
    "$trial/identity/TrialIdentity.cs" "$peer/service-signer/PlatformHostKey.cs" "$peer"/service-trial-inspection/*.cs \
    "$trial"/*.cs "$trial"/preflight/*.cs "$signing"/shared/*.cs "$signing"/service/TrialKey*.cs "$signing/service/TrialPipeClient.cs" \
    "$signing"/manager/*.cs "$key"/MachineKeyTrial*.cs "$key/tests/SyntheticCaller.cs" \
    "$peer/service-signer/tests/SyntheticIdentity.cs" "$peer/service-signer/tests/SyntheticLifecycle.cs" "$signing/tests/RealKeyChecks.cs"

# The key store comes from the key part, so whatever fake-cng.c has for it is renamed.
renames=
for name in NCryptOpenStorageProvider NCryptOpenKey NCryptGetProperty NCryptExportKey NCryptSignHash NCryptFreeObject \
    Tbsi_GetDeviceInfo fake_reset fake_open_handles fake_bad_calls; do renames="$renames -D$name=cng_$name"; done
# The renames contain no blanks of their own.
gcc -fPIC -Wall -Wextra -Werror -D_DEFAULT_SOURCE $renames -c -o "$work/cng.o" "$peer/service-signer/tests/fake-cng.c"
gcc -shared -fPIC -Wall -Wextra -Werror -D_DEFAULT_SOURCE -Dpipe_ReadFile=ReadFile -Dpipe_WriteFile=WriteFile \
    -Dpipe_CreateFileW=CreateFileW -Dpipe_GetKernelObjectSecurity=GetKernelObjectSecurity -Dpipe_CloseHandle=CloseHandle \
    -o "$work/libfake.so" "$signing/tests/fake-pipe.c" "$signing/tests/fake-ends.c" "$signing/tests/fake-real-key.c" "$work/cng.o" \
    -lcrypto -lpthread
{
    echo '<configuration>'
    for library in fake kernel32.dll advapi32.dll ntdll.dll ncrypt.dll bcrypt.dll tbs.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 300 "$mono" "$work/Checks.exe"
