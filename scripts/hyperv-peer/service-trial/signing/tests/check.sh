#!/bin/sh
# Builds both ends of the key exchange into one program and runs them against each other.
# No network access. Needs gcc and OpenSSL headers.
# Usage: check.sh <directory containing usr/bin/mono-sgen>
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
signing=$(cd "$(dirname "$0")/.." && pwd)
trial=$(cd "$signing/.." && pwd)
peer=$(cd "$trial/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

# As in the checks of the signer, a synthetic identity check replaces the real one. The entry of the
# service, TrialServiceHost.cs, is left out: the checks in entry build the whole payload.
"$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
    -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" -r:"$MONO_PATH/System.Core.dll" \
    -main:SigningChecks -out:"$work/Checks.exe" \
    "$peer/service-runtime/StopCode.cs" "$peer/service-runtime/ServiceLifecycle.cs" "$peer/service-runtime/SigningWindow.cs" \
    "$trial/identity/TrialIdentity.cs" "$peer/service-signer/PlatformHostKey.cs" "$peer"/service-trial-inspection/*.cs \
    "$trial"/*.cs "$trial"/preflight/*.cs "$signing"/shared/*.cs "$signing"/service/TrialKey*.cs "$signing/service/TrialPipeClient.cs" "$signing"/manager/*.cs \
    "$peer/service-signer/tests/SyntheticIdentity.cs" "$peer/service-signer/tests/SyntheticHostKey.cs" \
    "$peer/service-signer/tests/SyntheticLifecycle.cs" "$signing/tests/SyntheticKeyTrial.cs" "$signing/tests/SigningChecks.cs"
key=$(sed -n 's/.*KeyName = "\(Mitomein\.Trial\.[^"]*\)".*/\1/p' "$signing/tests/SyntheticKeyTrial.cs")
gcc -shared -fPIC -Wall -Wextra -Werror -D_DEFAULT_SOURCE -DKEY_NAME="\"$key\"" -Dpipe_ReadFile=ReadFile -Dpipe_WriteFile=WriteFile \
    -Dpipe_CreateFileW=CreateFileW -Dpipe_GetKernelObjectSecurity=GetKernelObjectSecurity -Dpipe_CloseHandle=CloseHandle \
    -o "$work/libfake.so" "$signing/tests/fake-pipe.c" "$signing/tests/fake-ends.c" "$peer/service-signer/tests/fake-cng.c" -lcrypto -lpthread
{
    echo '<configuration>'
    for library in fake kernel32.dll advapi32.dll ncrypt.dll bcrypt.dll tbs.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/Checks.exe.config"
timeout 300 "$mono" "$work/Checks.exe"
