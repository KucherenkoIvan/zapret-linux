# zapret-linux

Run [Flowseal's zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
strategies on Linux, to unblock Discord and un-throttle YouTube.

Flowseal ships Windows `.bat` files that start `winws2.exe` (zapret2 over
WinDivert). This tool reads those same files, translates the winws2 command
into [nfqws2](https://github.com/bol-van/zapret2) arguments plus an nftables
ruleset, and runs them. New Flowseal strategies work without code changes.

Flowseal 2.0 moved from zapret (`winws.exe`) to zapret2 (`winws2.exe`), where
strategies are Lua calls. Both generations work: releases up to 1.10 run on
[nfqws](https://github.com/bol-van/zapret), 2.0 and later on nfqws2. `fetch`
tells them apart and downloads the right one.

- One static Go binary. Needs `nft` at runtime; `fetch` downloads nfqws2.
- Uses the exact nfqws2 release Flowseal's `winws2.exe` was built from (read
  from the binary at fetch time), so every option means the same thing.
- Downloads are verified against GitHub's published SHA-256 digests.
- Touches only its own nftables table, `inet zapret_linux`. Queue rules use
  `bypass`, so traffic flows unmodified whenever nfqws2 is not running.

> **Status: experimental.** Every strategy passes `nfqws2 --dry-run` and
> loads its Lua, and traffic flows through nfqws2 in a container. It has
> been checked against real DPI once, with curl from a container on one
> connection that blocks Discord and YouTube: with Flowseal 2.0.0, `general`
> opened Discord and googlevideo, and `alt` opened `www.youtube.com` too,
> both for the machine itself and for a client routed through it. Video
> playback in a browser and Discord voice are still unchecked. If you
> try it, see [Testing on a real machine](#testing-on-a-real-machine).

## Requirements

- Linux with nftables: the `nft` command (package `nftables`).
- NFQUEUE in the kernel (`nfnetlink_queue`, `nft_queue`). Desktop distros
  ship them as modules that load on demand.
- root.
- systemd, only for `service`. Without it, use `zapret run`.
- x86_64 or arm64 for prebuilt binaries. `fetch --arch` also knows 386, arm,
  mips, mipsle and mips64.

## Install

There are no release builds yet. Build on any machine with Go 1.25+ (macOS
works) and copy the binary over:

```sh
git clone https://github.com/KucherenkoIvan/zapret-linux && cd zapret-linux
make build                      # bin/zapret-linux-amd64, bin/zapret-linux-arm64
scp bin/zapret-linux-amd64 box:/tmp/zapret
```

On the Linux machine:

```sh
sudo install -m 755 /tmp/zapret /usr/local/bin/zapret
sudo zapret fetch               # latest Flowseal + the matching nfqws2
```

Use `/usr/local/bin`, not `~/go/bin`. The service cannot see binaries under
`/home` (systemd `ProtectHome`), and `service install` refuses them.

Distro Go is usually older than 1.25 (Debian 12 ships 1.19). To build on
the box itself, install Go from go.dev, then run
`CGO_ENABLED=0 go build -o zapret ./cmd/zapret`.

## Use

```sh
zapret strategies                # list; * marks the configured one
sudo zapret run -s alt2          # try one in the foreground, Ctrl-C to stop
sudo zapret set strategy alt2    # keep it
sudo zapret service install      # validate, then run at boot (systemd)
sudo zapret status
```

`-s` takes a short name (`alt2`) or the full one (`"general (ALT2)"`).
Run commands with `sudo`, except `strategies`, `get` and `version`. The
others write default user lists on first use or need nft.

Update to a new Flowseal release:

```sh
sudo zapret fetch && sudo zapret service restart
```

Uninstall:

```sh
sudo zapret service remove
sudo zapret firewall down
sudo rm -rf /etc/zapret-linux /var/lib/zapret-linux /run/zapret-linux.lock /usr/local/bin/zapret
```

If networking misbehaves and you want everything gone right now:

```sh
sudo systemctl stop zapret-linux; sudo pkill -x 'nfqws2?'; sudo nft delete table inet zapret_linux
```

## Commands

| Command | |
|---|---|
| `fetch [--version V] [--nfqws-version V] [--arch A]` | download a Flowseal release and the nfqws2 (or nfqws) it was built with |
| `strategies` | list strategies with their short names (`general (ALT2)` → `alt2`) |
| `show [-s NAME]` | print the nfqws2 command and nftables rules; the network is not touched |
| `check [-s NAME \| --all]` | validate with `nfqws2 --dry-run`, then load the Lua scripts and payloads |
| `run [-s NAME]` | run in the foreground |
| `get [KEY]`, `set KEY VALUE` | settings; `set` validates the result and restarts the service if it runs |
| `service install\|remove\|restart\|status` | systemd unit `zapret-linux.service` |
| `status` | versions, settings (with the YouTube WS modes on offer), service and firewall state |
| `firewall down` | remove the nftables table (refused while a run is active) |

## Settings

Stored in `/etc/zapret-linux/config`. They mirror `service.bat`'s menu.

| Key | Values | Default |
|---|---|---|
| `strategy` | short or full name | `general` |
| `game_filter` | `off`, `all`, `tcp`, `udp` | `off` |
| `game_filter_tcp`, `game_filter_udp` | port ranges, e.g. `1024-65535` | `1024-65535` |
| `ipset` | `loaded` (Flowseal's list), `none` (match nothing), `any` (match everything) | `none` |
| `youtube_ws` | `default` (the mode Flowseal starts with), `disabled`, or a mode name; Flowseal 2.0+ | `default` |
| `interface` | limit to one outgoing interface; empty for all | empty |
| `queue` | NFQUEUE number | `200` |
| `ipv6` | `true`, `false` | `true` |

The defaults are those of a fresh Flowseal install. That includes
`ipset=none`: Flowseal ships its IP list switched off, parked in
`lists/ipset-all.txt.backup`, and `ipset=loaded` turns it on.

### YouTube WS

Flowseal 2.0 adds a switch that is on by default: an extra profile for
`googlevideo.com`, where YouTube video comes from. It shrinks the TCP window
in the handshake so the server splits its first reply, then scales the
window back up for the rest of the connection. `zapret status` lists the
modes of the installed release (`ws-disorder` is Flowseal's default,
`ws-fake` and `ws-disorder2` are the alternatives).

Two things follow from how it works:

- Every outgoing TCP packet to the strategy's ports goes through nfqws2 for
  as long as the connection lives, not only the first nine. Scaling the
  window back needs every ACK. It costs CPU on fast uploads.
- The first connection to each googlevideo server is reset once on purpose:
  the window has to be set in the first packet, before the server name is
  known, so nfqws2 learns the address and catches the retry. Browsers retry
  by themselves. A single `curl` to googlevideo fails the first time.

`sudo zapret set youtube_ws disabled` turns it off: first packets only, no
reset. On the one connection tested, googlevideo then stayed blocked under
`general`.

Your own lists live in `/etc/zapret-linux/lists/` (`list-general-user.txt`,
`list-exclude-user.txt`, `ipset-exclude-user.txt`) and survive updates. One
domain or IP/CIDR per line. Keep them non-empty: nfqws2 treats an empty
include list as "match everything". nfqws2 re-reads edited lists without a
restart.

## Files

| Path | |
|---|---|
| `/usr/local/bin/zapret` | this tool |
| `/etc/zapret-linux/config` | settings |
| `/etc/zapret-linux/lists/` | user lists |
| `/var/lib/zapret-linux/flowseal/` | unpacked Flowseal release (strategies, `service.bat`, lists, fake payloads, Lua scripts, test targets) |
| `/var/lib/zapret-linux/nfqws2` | nfqws2 binary (`nfqws` for Flowseal 1.x) |
| `/etc/systemd/system/zapret-linux.service` | unit, written by `service install` |

## Testing on a real machine

This is what still needs proving: that a strategy gets traffic past real
DPI. You need a Linux box on a connection where Discord and YouTube are
actually blocked or throttled.

### 1. Preflight

```sh
uname -r; nft --version
sudo modprobe nfnetlink_queue nft_queue && echo "nfqueue ok"
sysctl net.ipv4.tcp_timestamps      # must be 1: the fooling=ts strategies need it
sudo nft list ruleset | grep -iE 'queue|zapret' || echo "no other queue rules"
```

Before testing, turn off anything else that bypasses DPI or tunnels
traffic: VPNs, another zapret install, GoodbyeDPI-likes. They hide the
result.

DNS is out of scope, as it is for Flowseal. If your ISP poisons DNS for
these domains, configure DoH or DoT first (for example systemd-resolved
`DNSOverTLS=yes` with 1.1.1.1). Otherwise no strategy will help.

### 2. Baseline without zapret

Flowseal's own target list comes with `fetch`:

```sh
probe() {
  grep -v '^#' /var/lib/zapret-linux/flowseal/utils/targets.txt | grep -oE 'https://[^"]+' |
  while read -r u; do
    printf '%-38s %s\n' "$u" "$(curl -s -o /dev/null -m 8 -w '%{http_code} %{time_total}s' "$u")"
  done
}
probe
```

`000` means the connection failed (blocked). Also note in a browser how
YouTube video plays at 1080p, and whether Discord loads and can join a voice
channel.

### 3. Find a working strategy

```sh
sudo -v   # cache the password: a backgrounded sudo cannot prompt
for s in $(zapret strategies | awk 'NR>1 {print ($1=="*") ? $2 : $1}'); do
  echo "== $s"
  sudo zapret run -s "$s" > "/tmp/zapret-$s.log" 2>&1 &
  sleep 2; probe > /dev/null; probe
  sudo pkill -TERM -x zapret; wait
done 2>&1 | tee /tmp/zapret-sweep.txt
```

`probe` runs twice and only the second pass is shown: with
[YouTube WS](#youtube-ws) on, the first connection to googlevideo after each
start is reset on purpose.

Strategies where every target answers are candidates. curl only proves the
TLS handshake gets through. For the real check, run the best candidates in
the foreground and use the browser and Discord:

- YouTube: 1080p plays without stalls. This exercises the QUIC (UDP 443) and
  TCP 443 profiles. Watch for a few minutes and seek. A video can start from
  a cache inside the provider's network, which may not be filtered at all,
  and move to Google's own servers later. A probe that only reaches the
  cache passes while the video stalls.
- Discord: the app logs in and joins a voice channel; voice is UDP
  50000-50100.
- Watch traffic hit nfqws2:
  `sudo nft list table inet zapret_linux | grep counter`. The counters should
  grow as you browse.

If games are the problem, repeat with `sudo zapret set game_filter all`.

### 4. Service and lifecycle

```sh
WINNER=alt2                            # the strategy that worked for you
sudo zapret set strategy "$WINNER"
sudo zapret service install && sudo zapret status    # service active, firewall loaded
sudo reboot
# after boot:
sudo zapret status; journalctl -u zapret-linux -b --no-pager | tail -20
sudo zapret set game_filter all        # service restarts by itself
sudo systemctl stop zapret-linux
sudo nft list table inet zapret_linux  # must fail: table removed on stop
sudo zapret service remove
```

### 5. What to report

The distro, kernel, and connection type (ISP, mobile or home). Then:

- `/tmp/zapret-sweep.txt`;
- which strategy worked for YouTube, Discord text and Discord voice;
- `sudo zapret status`;
- for a failing case, `sudo zapret show` and the log in `/tmp/zapret-<name>.log`.

## How the translation works

| Windows (winws2, winws) | Linux |
|---|---|
| `--wf-tcp-out`, `--wf-udp-out` (`--wf-tcp`, `--wf-udp` in 1.x) | nftables `tcp/udp dport` sets queueing to nfqws2 |
| `--wf-tcp-empty=1` | no packet limit on outgoing TCP |
| `--wf-l3` | which address families get rules |
| WinDivert LAN filter | `lan4`/`lan6` exclusion sets |
| `%BIN%`, `%LISTS%`, `%LUA%` | paths into the unpacked release; user lists come from `/etc/zapret-linux/lists/` |
| `%GameFilter*%`, `%YoutubeWS*%` | values from the settings, computed as `service.bat` does |
| `--wf-raw*`, `--wf-*-in`, `--wf-icmp-*`, `--wf-ipp-*` | rejected: no nftables translation (no shipped strategy uses them) |
| `--ssid-filter`, `--nlm-*`, `--wf-iface`, `--wf-save`, `--wf-dup-check`, `--wf-priority` | dropped with a warning |
| `ip_id=zero` in a `--lua-desync` function | `ip_id=seq`; see [IP ID](#ip-id) |
| everything else | passed to nfqws2 unchanged |

Only the first packets of each connection go to nfqws2: 9 outgoing, 3
incoming for TCP, mirroring upstream zapret. Strategies only act on those.
The exception is `--wf-tcp-empty=1`, which YouTube WS sets: then every
outgoing TCP packet is queued. `zapret show` prints the result for any
strategy.

nfqws2 runs with `bin/` of the unpacked release as its working directory,
like `winws2.exe` does: Flowseal's `blobs.lua` opens the fake payloads by
bare file name.

### IP ID

Flowseal's 2.0 strategies and every YouTube WS mode pass `ip_id=zero` to
their desync functions. Upstream documents that the option behaves
differently on Windows and elsewhere.

- zapret2 manual, [standard ipid](https://github.com/bol-van/zapret2/blob/master/docs/manual.en.md#standard-ipid):
  "Windows replaces zero `ip_id`s with its own sequence, whereas other
  operating systems do not." On `repeats` the same manual says the copies
  are binary-identical, IP ID included, and "if you need the `ip_id` to
  change, you can set it to 0; Windows will then automatically fill in
  incrementing values. Other systems will not do this."
- zapret readme, [IP_ID assignment](https://github.com/bol-van/zapret/blob/master/docs/readme.en.md#ip_id-assignment):
  "Some DPIs check ipv4 ip_id value", and packets that repeat an ID can
  trigger a block. On `zero` it says "Linux and BSD will send zero, Windows
  will replace zero with it's own counter."

On Windows `zero` hands the numbering to the system. Originals, fakes and
each repeat get the next ID of one ordinary sequence. nfqws2 given the same
option sends every generated packet with ID 0.

This broke YouTube on a network that filters Google's own video servers by
address. nfqws2 split the ClientHello into pieces that all carried ID 0.
The first two reached the server and the third never did. TCP to those
servers failed under all 24 strategies, while the same strategy worked on a
Windows machine on the same network. A video started from a cache inside
the provider's network and stalled when the player moved on.

zapret-linux rewrites `ip_id=zero` to `ip_id=seq`. With `seq` nfqws2 counts
IDs up from the ID of the packet it replaces, the closest it gets to the
Windows sequence without the system's help. TCP then got through under
every strategy. `ip_id=rnd` and no option at all worked too.

Two differences from Windows remain.

- With `repeats=N` the N copies share one ID, as the manual says. On that
  network, QUIC fakes with one ID each passed as often as the shipped
  `repeats`, so zapret-linux leaves `repeats` alone.
- The system does not know which IDs nfqws2 used, so a later packet of the
  connection can repeat one.

zapret-linux passes `--ip-id=zero` of Flowseal 1.x to nfqws unchanged. A
test on the same network showed no difference between `zero` and `seq`
there.

## Other devices through this machine

The rules sit in postrouting, after source NAT, so they also cover traffic
this machine forwards: a phone that uses it as a gateway, a WireGuard
client, a container. Forwarding and NAT are yours to set up; this tool adds
nothing for them and needs no setting. `interface` can limit queueing to the
uplink.

nfqws2 then works on packets that already carry this machine's address. What
it generates from them skips conntrack. The one packet it sends towards the
client, the YouTube WS reset, stays tracked so conntrack translates it back
and forwards it.

## Known limitations

- Two fwmark bits are taken, as in upstream zapret: `0x40000000` on packets
  nfqws2 sends, and `0x20000000` on packets queued to it, which nfqws2
  copies to what it makes of them. Packets with both bits bypass conntrack.
  Software whose own fwmark sets the first bit (Mullvad's `0x6d6f6c65` does)
  is not queued, and with both bits its packets go untracked. The bits are
  fixed in this tool.
- One instance at a time: the service and `zapret run` share a lock.
- `ip_id=zero` becomes `ip_id=seq`, which is close to what Windows sends
  but not the same; see [IP ID](#ip-id).
- If the runner is killed with SIGKILL outside systemd, nfqws2 keeps running
  and holds the queue: `sudo pkill -x 'nfqws2?' && sudo zapret firewall down`.
- The YouTube WS modes are read from `service.bat` by pattern. If Flowseal
  rewrites that section, strategies refuse to run until this tool is
  updated or `youtube_ws` is set to `disabled`.
- Not yet ported from `service.bat`: the automatic strategy tester, update
  check, ipset and hosts updates, replacing the active fake payloads, and
  diagnostics.

## Development

```sh
make test    # unit tests, golden files for every strategy of Flowseal 1.10.3 and 2.0.0
make lint
make smoke   # end-to-end in a throwaway Docker container (own netns)
make golden  # after bumping Flowseal fixtures; review the diff
make build   # static linux/amd64 + linux/arm64 binaries in bin/
```

The smoke test never touches the host network: the container gets its own
network namespace and only the capabilities it needs, no `--privileged`.

## License

0BSD. Flowseal's strategies, lists, payloads and Lua scripts in
`internal/strategy/testdata` are MIT-licensed by bol-van and Flowseal; see
the LICENSE there.
