#!/usr/bin/env bash
# End-to-end smoke test inside a throwaway Linux container.
#
# The container gets its own network namespace (default bridge, never
# --network host) and only NET_ADMIN + NET_RAW — no --privileged — so every
# nftables rule and NFQUEUE binding lives and dies with the container.
# Nothing here touches the host's network stack.
#
# Usage: test/smoke.sh   (needs docker; downloads Flowseal + nfqws2, and the
# last zapret-based Flowseal + nfqws)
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
# The last release on the old core (winws.exe, nfqws) must keep working.
"$work/zapret-host" --root "$work/root1" fetch --arch "$goarch" --version 1.10.4

docker run --rm -i \
  --network bridge --cap-drop ALL \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SETUID --cap-add SETGID \
  --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL \
  -v "$work:/src:ro" \
  debian:bookworm-slim bash -s <<'IN'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null && apt-get -qq install -y nftables curl ca-certificates procps >/dev/null

cp -a /src/root /z && cp -a /src/root1 /z1 && chmod -R a+rX /z /z1
install -m 755 /src/zapret /usr/local/bin/zapret
z() { zapret --root /z "$@"; }
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; exit 1; }
# has PATTERN TEXT: grep over captured text. Piping a command into `grep -q`
# under pipefail fails at random: grep exits on the first match and the
# writer dies of SIGPIPE.
has() { grep -qE -- "$1" <<<"$2"; }
# wait_table: the runner loads the table once nfqws has survived startup.
wait_table() { for i in $(seq 1 20); do nft list table inet zapret_linux >/dev/null 2>&1 && return; sleep 0.25; done; }
# reach URL: any HTTP answer counts; 000 is a failed connection.
reach() { code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$1") || true; [ "$code" != 000 ]; }
urls="https://discord.com https://www.youtube.com https://www.google.com"
# run_and_probe ROOT BINARY: run the configured strategy, push traffic
# through the queue, stop with SIGTERM and expect a clean exit. A site that
# answers without zapret must still answer through the queue. A site this
# network blocks may stay blocked: whether a strategy beats the local DPI is
# not what this test is about.
run_and_probe() {
  zapret --root "$1" run > /tmp/run.log 2>&1 &
  pid=$!
  wait_table
  has 'queue (num 200 bypass|flags bypass to 200)' "$(nft list table inet zapret_linux)" || { cat /tmp/run.log; fail "table not loaded"; }
  pgrep -x "$2" >/dev/null || fail "$2 not running"
  for url in $urls; do
    if reach "$url"; then
      echo "$url -> $code"
    elif has " $url " " $open "; then
      cat /tmp/run.log; fail "$url answers without zapret but not with the queue active"
    else
      echo "$url -> still blocked on this network"
    fi
  done
  queued=$(nft list table inet zapret_linux | grep -oE 'counter packets [0-9]+' | awk '{s+=$3} END {print s+0}')
  echo "packets handed to $2: $queued"
  [ "$queued" -gt 0 ] || fail "nothing was queued"
  kill -TERM $pid; wait $pid || { cat /tmp/run.log; fail "run did not exit cleanly on SIGTERM"; }
  nft list table inet zapret_linux >/dev/null 2>&1 && fail "table left behind after SIGTERM"
  pgrep -x "$2" >/dev/null && fail "$2 left running"
  echo ok
}

step "baseline: what this network reaches without zapret"
open=""
for url in $urls; do
  if reach "$url"; then open="$open $url"; echo "$url -> $code"; else echo "$url -> blocked on this network"; fi
done
[ -n "$open" ] || fail "no test site answers; is there a network?"

step "every strategy passes nfqws2 --dry-run and loads its Lua"
z check --all

step "run (YouTube WS on, Flowseal's default): whole TCP connections are queued"
z set strategy general
plan=$(z show)
has '--name=GooglevideoWS' "$plan" || fail "YouTube WS profile missing"
has 'tcp dport .* ct original packets' "$plan" && fail "outgoing TCP is limited to the first packets"
run_and_probe /z nfqws2

step "run (YouTube WS off): first packets only"
z set youtube_ws disabled
plan=$(z show)
has '--name=GooglevideoWS' "$plan" && fail "YouTube WS profile still there"
[ "$(grep -cE 'tcp dport .* ct original packets 1-9 ' <<<"$plan")" = 2 ] || fail "outgoing TCP is not limited"
run_and_probe /z nfqws2
z set youtube_ws default

step "Flowseal 1.10.4 (zapret, nfqws): every strategy checks, one runs"
zapret --root /z1 check --all
run_and_probe /z1 nfqws

step "SIGKILL: firewall down cleans up what the crash left"
zapret --root /z run > /tmp/run2.log 2>&1 &
pid=$!
wait_table
kill -KILL $pid; wait $pid 2>/dev/null || true
pkill -KILL -x nfqws2 || true
nft list table inet zapret_linux >/dev/null 2>&1 || fail "expected leftover table after SIGKILL"
curl -s -o /dev/null -m 10 -w 'with orphaned rules (bypass): %{http_code}\n' https://www.google.com || true
z firewall down
nft list table inet zapret_linux >/dev/null 2>&1 && fail "firewall down did not remove table"
z firewall down
echo ok

step "lock: a second run and firewall down refuse while one runs"
zapret --root /z run > /tmp/run3.log 2>&1 &
pid=$!
wait_table
if z run -s alt > /tmp/second.log 2>&1; then fail "second run started"; fi
grep -q 'already running' /tmp/second.log || { cat /tmp/second.log; fail "second run: wrong error"; }
if z firewall down 2>/dev/null; then fail "firewall down ran under a live run"; fi
nft list table inet zapret_linux >/dev/null 2>&1 || fail "first run's table was removed"
echo ok

step "SIGHUP (closed SSH session) cleans up like SIGTERM"
kill -HUP $pid; wait $pid || true
nft list table inet zapret_linux >/dev/null 2>&1 && fail "table left behind after SIGHUP"
pgrep -x nfqws2 >/dev/null && fail "nfqws2 left running after SIGHUP"
echo ok

step "umask 077: files stay readable for nfqws2 after it drops root"
rm -rf /z/etc/zapret-linux/lists /z/var/lib/zapret-linux/generated
(umask 077 && z set ipset none && z check)
stat -c '%a %n' /z/etc/zapret-linux/lists /z/etc/zapret-linux/lists/list-general-user.txt /z/var/lib/zapret-linux/generated
echo ok

step "ipset loaded: Flowseal's real list, not the placeholder it ships in its place"
z set ipset loaded
has '--ipset=/z/var/lib/zapret-linux/flowseal/lists/ipset-all\.txt\.backup' "$(z show)" || fail "loaded does not use the shipped list"
z check
echo ok

step "game filter + ipset any + ipv4-only"
z set game_filter all && z set ipset any && z set ipv6 false
z check
has 'ip6 daddr' "$(z show)" && fail "ipv6 rules with ipv6=false"
echo ok

printf '\nALL SMOKE TESTS PASSED\n'
IN
