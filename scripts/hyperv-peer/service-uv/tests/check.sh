#!/bin/sh
# Builds the components with synthetic logons, clocks and answers, without network access.
# Usage: check.sh <directory containing usr/bin/mono-sgen>. Needs cc.
set -eu
[ $# -eq 1 ] || { echo "usage: check.sh <mono-root>" >&2; exit 2; }
mono_root=$(cd "$1" && pwd)
uv=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unshare -Urn cc -shared -fPIC -Wall -Wextra -Werror -o "$work/libfake.so" "$uv/tests/fake-logon.c"
unshare -Urn cc -shared -fPIC -pthread -Wall -Wextra -Werror -o "$work/libscm.so" "$uv/tests/fake-scm.c"
export MONO_PATH="$mono_root/usr/lib/mono/4.5"
export MONO_CFG_DIR="$mono_root/etc" LD_LIBRARY_PATH="$mono_root/usr/lib"
mono="$mono_root/usr/bin/mono-sgen"

compile() {
    unshare -Urn "$mono" "$MONO_PATH/mcs.exe" -noconfig -nostdlib -langversion:5 -platform:x64 -warn:4 -warnaserror \
        -r:"$MONO_PATH/mscorlib.dll" -r:"$MONO_PATH/System.dll" "$@" "$uv/WindowsLogon.cs"
}

compile -out:"$work/UvChecks.exe" -r:"$MONO_PATH/System.Core.dll" "$uv/SessionUserVerification.cs" \
    "$uv/SessionChangeReceiver.cs" "$uv/tests/UvChecks.cs"
compile -out:"$work/OwnLogonChecks.exe" -r:"$MONO_PATH/System.Core.dll" "$uv/OwnLogon.cs" "$uv/tests/OwnLogonChecks.cs"
compile -out:"$work/OwnLogonProbe.exe" "$uv/OwnLogon.cs" "$uv/OwnLogonProbe.cs"
hello() {
    compile "$@" -r:"$MONO_PATH/System.Windows.Forms.dll" -r:"$MONO_PATH/System.Drawing.dll" "$uv/HelloLinkProbe.cs" \
        "$uv/../ConsentInteropProbe.cs" "$uv/OwnLogon.cs" "$uv/SessionUserVerification.cs"
}
hello -out:"$work/HelloLinkProbe.exe" -main:HelloLinkProbe
hello -out:"$work/HelloLinkChecks.exe" -main:HelloLinkChecks "$uv/tests/HelloLinkChecks.cs"
{
    echo '<configuration>'
    for library in fake kernel32.dll advapi32.dll wtsapi32.dll; do
        echo "<dllmap dll=\"$library\" target=\"$work/libfake.so\"/>"
    done
    echo '</configuration>'
} > "$work/OwnLogonChecks.exe.config"
echo "<configuration><dllmap dll=\"scm\" target=\"$work/libscm.so\"/></configuration>" > "$work/UvChecks.exe.config"
timeout 60 unshare -Urn "$mono" "$work/UvChecks.exe"
timeout 60 unshare -Urn "$mono" "$work/OwnLogonChecks.exe"
timeout 60 unshare -Urn "$mono" "$work/HelloLinkChecks.exe"
# Outside Windows the probe must say so instead of simulating a result.
status=0
output=$(timeout 60 unshare -Urn "$mono" "$work/OwnLogonProbe.exe") || status=$?
[ "$status $output" = "2 ownLogon=unsupported" ] || { echo "FAIL probe outside Windows" >&2; exit 1; }
echo "ok   probe refuses to run outside Windows"
status=0
output=$(timeout 60 unshare -Urn "$mono" "$work/HelloLinkProbe.exe" --hello-link-once) || status=$?
[ "$status $output" = "2 helloLink=unsupported" ] || { echo "FAIL Hello trial outside Windows" >&2; exit 1; }
echo "ok   Hello trial refuses to run outside Windows"
