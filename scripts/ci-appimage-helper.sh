#!/usr/bin/env bash
# CI test of the Linux root helper, started as Cornwall starts it: pkexec
# runs the real .AppImage file with --helper. The workflow first adds a
# polkit rule, so the runner user passes pkexec without a password.
#
# The helper gets one rule: block curl. Then:
#   - curl of the runner user (the user in PKEXEC_UID) must fail;
#   - curl of root (another user) must still work;
#   - after stdin closes, the helper removes everything and curl works.
#
# Usage: scripts/ci-appimage-helper.sh /full/path/Cornwall-linux-x64.AppImage
set -euo pipefail

app="$1"
url="https://github.com"
curl_bin="$(command -v curl)"
curl_bin="$(readlink -f "$curl_bin")"

fetch() { "$@" -sS -m 15 -o /dev/null "$url"; }

fetch curl || { echo "curl must work before the test"; exit 1; }

coproc HELPER { pkexec "$app" --helper; }
helper_in="${HELPER[1]}"
helper_out="${HELPER[0]}"

printf 'apply\t1\n%s\t1\t0\n' "$curl_bin" >&"$helper_in"
if ! read -r -t 120 reply <&"$helper_out"; then
  echo "The helper did not answer."
  exit 1
fi
echo "Helper answer: $reply"
if [ "$reply" != "ok" ]; then
  exit 1
fi
sleep 1

if fetch curl; then
  echo "FAIL: curl of the runner user was not blocked."
  exit 1
fi
echo "OK: curl of the runner user is blocked."

if ! fetch sudo curl; then
  echo "FAIL: curl of root (another user) was blocked."
  exit 1
fi
echo "OK: curl of root is not blocked."

# Closing stdin tells the helper to remove its rules and stop.
eval "exec ${helper_in}>&-"
wait "$HELPER_PID"
echo "The helper stopped."

if sudo nft list table inet cornwall > /dev/null 2>&1; then
  echo "FAIL: the nftables table is still there."
  exit 1
fi
if [ -e /sys/fs/cgroup/cornwall ] || [ -e /run/cornwall ]; then
  echo "FAIL: the cgroup or the state folder is still there."
  exit 1
fi
fetch curl || { echo "FAIL: curl does not work after the helper stopped."; exit 1; }
echo "OK: the helper removed everything."
