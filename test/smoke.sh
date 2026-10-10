#!/usr/bin/env bash
# End-to-end smoke test inside a throwaway Linux container.
#
# The container gets its own network namespace (default bridge, never
# --network host) and only NET_ADMIN + NET_RAW — no --privileged — so every
# nftables rule and NFQUEUE binding lives and dies with the container.
# Nothing here touches the host's network stack.
#
# Usage: test/smoke.sh   (needs docker; downloads Flowseal + nfqws)
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
arch=$(docker info --format '{{.Architecture}}')
case "$arch" in
  aarch64|arm64) goarch=arm64 ;;
  x86_64|amd64)  goarch=amd64 ;;
  *) echo "unsupported docker arch $arch" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
GOOS=linux GOARCH=$goarch CGO_ENABLED=0 go build -C "$repo" -o "$work/zapret" ./cmd/zapret
# fetch only downloads files, so it runs on the host with a native build.
go build -C "$repo" -o "$work/zapret-host" ./cmd/zapret
"$work/zapret-host" --root "$work/root" fetch --arch "$goarch"

docker run --rm -i \
  --network bridge --cap-drop ALL \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SETUID --cap-add SETGID \
  --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL \
  -v "$work:/src:ro" \
  debian:bookworm-slim bash -s <<'IN'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null && apt-get -qq install -y nftables curl ca-certificates procps >/dev/null

cp -a /src/root /z && chmod -R a+rX /z
install -m 755 /src/zapret /usr/local/bin/zapret
z() { zapret --root /z "$@"; }
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; exit 1; }

step "every strategy passes nfqws --dry-run"
z check --all

step "run: rules appear, traffic flows through the queue"
z set strategy general
zapret --root /z run > /tmp/run.log 2>&1 &
pid=$!
for i in $(seq 1 20); do nft list table inet zapret_linux >/dev/null 2>&1 && break; sleep 0.25; done
nft list table inet zapret_linux | grep -qE 'queue (num 200 bypass|flags bypass to 200)' || { cat /tmp/run.log; fail "table not loaded"; }
pgrep -x nfqws >/dev/null || fail "nfqws not running"
for url in https://discord.com https://www.youtube.com https://www.google.com; do
  code=$(curl -s -o /dev/null -m 15 -w '%{http_code}' "$url") || true
  echo "$url -> $code"
  [ "$code" != 000 ] || fail "$url unreachable with queue active"
done
queued=$(nft list table inet zapret_linux | grep -oE 'counter packets [0-9]+' | awk '{s+=$3} END {print s+0}')
echo "packets handed to nfqws: $queued"
[ "$queued" -gt 0 ] || fail "nothing was queued"

step "SIGTERM: nfqws stops, rules removed"
kill -TERM $pid; wait $pid || true
nft list table inet zapret_linux >/dev/null 2>&1 && fail "table left behind after SIGTERM"
pgrep -x nfqws >/dev/null && fail "nfqws left running"
echo ok

step "SIGKILL: firewall down cleans up what the crash left"
zapret --root /z run > /tmp/run2.log 2>&1 &
pid=$!
for i in $(seq 1 20); do nft list table inet zapret_linux >/dev/null 2>&1 && break; sleep 0.25; done
kill -KILL $pid; wait $pid 2>/dev/null || true
pkill -KILL -x nfqws || true
nft list table inet zapret_linux >/dev/null 2>&1 || fail "expected leftover table after SIGKILL"
curl -s -o /dev/null -m 15 -w 'with orphaned rules (bypass): %{http_code}\n' https://www.google.com
z firewall down
nft list table inet zapret_linux >/dev/null 2>&1 && fail "firewall down did not remove table"
z firewall down
echo ok

step "lock: a second run and firewall down refuse while one runs"
zapret --root /z run > /tmp/run3.log 2>&1 &
pid=$!
for i in $(seq 1 20); do nft list table inet zapret_linux >/dev/null 2>&1 && break; sleep 0.25; done
if z run -s alt > /tmp/second.log 2>&1; then fail "second run started"; fi
grep -q 'already running' /tmp/second.log || { cat /tmp/second.log; fail "second run: wrong error"; }
if z firewall down 2>/dev/null; then fail "firewall down ran under a live run"; fi
nft list table inet zapret_linux >/dev/null 2>&1 || fail "first run's table was removed"
echo ok

step "SIGHUP (closed SSH session) cleans up like SIGTERM"
kill -HUP $pid; wait $pid || true
nft list table inet zapret_linux >/dev/null 2>&1 && fail "table left behind after SIGHUP"
pgrep -x nfqws >/dev/null && fail "nfqws left running after SIGHUP"
echo ok

step "umask 077: files stay readable for nfqws after it drops root"
rm -rf /z/etc/zapret-linux/lists /z/var/lib/zapret-linux/generated
(umask 077 && z set ipset none && z check)
stat -c '%a %n' /z/etc/zapret-linux/lists /z/etc/zapret-linux/lists/list-general-user.txt /z/var/lib/zapret-linux/generated
z set ipset loaded
echo ok

step "game filter + ipset any + ipv4-only"
z set game_filter all && z set ipset any && z set ipv6 false
z check
z show | grep -q 'ip6 daddr' && fail "ipv6 rules with ipv6=false"
echo ok

printf '\nALL SMOKE TESTS PASSED\n'
IN
