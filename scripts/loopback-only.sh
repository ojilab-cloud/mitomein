#!/bin/sh
# Run a check in a network namespace that has only loopback, as the caller's own
# non-root UID/GID. The second namespace drops the capabilities used to raise lo.
set -eu
uid=$(id -u) gid=$(id -g)
[ "$uid" -ne 0 ] || { echo 'run as a non-root user' >&2; exit 1; }
export CLOUDFLARE_CF_FETCH_ENABLED=false
exec unshare -Urn sh -c 'ip link set lo up && uid=$1 gid=$2 && shift 2 &&
  exec unshare -U --map-user="$uid" --map-group="$gid" -- "$@"' sh "$uid" "$gid" "$@"
