#!/bin/sh
# Builds TrialPasskey.cs as C# 5 and runs it against a fake webauthn.dll, without network access.
# Usage: check-passkey.sh <directory containing usr/bin/mono-sgen> <webauthn.h>. Needs cc.
# The header is https://raw.githubusercontent.com/microsoft/webauthn/master/webauthn.h, kept out of this repository.
set -eu
[ $# -eq 2 ] || { echo "usage: check-passkey.sh <mono-root> <webauthn.h>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
trial=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$2" "$work/webauthn.h"
echo "da82d5be6b90a2706185ae44ad93649bcefc0f89c97ab930ec4e6f0abb7b2283  $work/webauthn.h" | sha256sum -c --quiet
: > "$work/winapifamily.h"
: > "$work/guiddef.h"
unshare -Urn cc -shared -fPIC -Wall -Wextra -Werror -include "$trial/tests/windows-types.h" -isystem "$work" \
    -o "$work/libfake.so" "$trial/tests/fake-webauthn.c"
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"
compile() {
    unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" "$@" "$trial/TrialPasskey.cs"
}
compile -out:"$work/TrialPasskey.exe"
compile -out:"$work/PasskeyChecks.exe" -main:PasskeyChecks "$trial/tests/PasskeyChecks.cs"
printf '<configuration><dllmap dll="fake" target="%s"/><dllmap dll="webauthn.dll" target="%s"/></configuration>\n' \
    "$work/libfake.so" "$work/libfake.so" > "$work/PasskeyChecks.exe.config"
timeout 60 unshare -Urn "$mono" "$work/PasskeyChecks.exe"
status=0
output=$(timeout 60 unshare -Urn "$mono" "$work/TrialPasskey.exe" --list) || status=$?
[ "$status $output" = "2 trialPasskey=unsupported" ] || { echo "FAIL outside Windows: $status $output" >&2; exit 1; }
echo "ok   refuses to run outside Windows"
