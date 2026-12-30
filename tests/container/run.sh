#!/bin/sh
# Real SSH logins against gatelord in three throwaway containers on a Proxmox node.
# Run from the machine that has the build; it copies the files to the node, runs one stage, removes them.
#
#   ./run.sh main           wipe the test containers, set everything up, run the cases
#   (restart the server container: ssh $NODE sudo pct reboot $SERVER_ID)
#   ./run.sh after-restart  check that it all still works
#
# Required: NODE (ssh destination with passwordless sudo), SERVER_ID, CLIENT_ID, LIST_ID (VMIDs),
# SERVER_IP, LIST_IP (container addresses, reachable from each other).
# Optional: GATELORD_BIN, GATELORD_DIST, HOSTNAME_PREFIX (default gatelord-test-).
#
# The containers must exist and run a systemd distribution with OpenSSH, curl 8.4+, openssl and
# python3. `main` destroys every gatelord setting and test account inside them, so it only touches
# containers whose hostname starts with HOSTNAME_PREFIX.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
: "${NODE:?}" "${SERVER_ID:?}" "${CLIENT_ID:?}" "${LIST_ID:?}" "${SERVER_IP:?}" "${LIST_IP:?}"
stage=${1:?usage: run.sh main|after-restart}
case $stage in main | after-restart) ;; *) echo "unknown stage: $stage" >&2; exit 1 ;; esac
bin=${GATELORD_BIN:-$here/../../target/release/gatelord}
dist=${GATELORD_DIST:-$here/../../dist}
prefix=${HOSTNAME_PREFIX:-gatelord-test-}

stage_dir=$(mktemp -d)
trap 'rm -rf "$stage_dir"' EXIT
cp "$here/test.sh" "$bin" "$dist/gatelord-resign.service" "$dist/gatelord-resign.timer" "$stage_dir/"
tar -C "$stage_dir" -c . | ssh "$NODE" \
  "d=\$(mktemp -d) && tar -x -C \"\$d\" && sudo -n env SERVER_ID='$SERVER_ID' CLIENT_ID='$CLIENT_ID' LIST_ID='$LIST_ID' \
   SERVER_IP='$SERVER_IP' LIST_IP='$LIST_IP' PREFIX='$prefix' bash \"\$d/test.sh\" $stage; r=\$?; rm -rf \"\$d\"; exit \$r"
