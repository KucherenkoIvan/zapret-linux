# zapret-linux

Run [Flowseal's zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
strategies on Linux.

Flowseal ships Windows `.bat` files that start `winws.exe` (zapret over
WinDivert). This tool reads those same files, translates the winws command
into [nfqws](https://github.com/bol-van/zapret) arguments plus an nftables
ruleset, and runs them. New Flowseal strategies work without code changes.

- One static Go binary, no runtime dependencies beyond `nft`.
- Uses the exact nfqws release Flowseal's `winws.exe` was built from (read
  from the binary at fetch time), so every option means the same thing.
- Downloads are verified against GitHub's published SHA-256 digests.
- Touches only its own nftables table, `inet zapret_linux`. Queue rules use
  `bypass`, so traffic flows unmodified whenever nfqws is not running.

## Quick start

```sh
sudo install -m 755 zapret-linux-amd64 /usr/local/bin/zapret
sudo zapret fetch              # latest Flowseal + matching nfqws
zapret strategies              # list; * marks the configured one
sudo zapret run -s alt2        # try one in the foreground, Ctrl-C to stop
sudo zapret set strategy alt2  # keep it
sudo zapret service install    # run at boot (systemd)
```

Requirements: Linux with nftables (`nft`), kernel NFQUEUE support
(`nfnetlink_queue`, standard on desktop distros), root.

## Commands

| Command | |
|---|---|
| `fetch [--version V] [--nfqws-version V]` | download a Flowseal release and the nfqws it was built with |
| `strategies` | list strategies with their short names (`general (ALT2)` → `alt2`) |
| `show [-s NAME]` | print the nfqws command and nftables rules without changing anything |
| `check [-s NAME \| --all]` | validate with `nfqws --dry-run` |
| `run [-s NAME]` | run in the foreground |
| `get [KEY]`, `set KEY VALUE` | settings; `set` restarts the service if it runs |
| `service install\|remove\|restart\|status` | systemd unit |
| `status` | versions, settings, service and firewall state |
| `firewall down` | remove the nftables table |

## Settings

Stored in `/etc/zapret-linux/config`. They mirror `service.bat`'s menu.

| Key | Values | Default |
|---|---|---|
| `strategy` | name or short name | `general` |
| `game_filter` | `off`, `all`, `tcp`, `udp` | `off` |
| `game_filter_tcp`, `game_filter_udp` | port ranges, e.g. `1024-65535` | `1024-65535` |
| `ipset` | `loaded` (Flowseal's list), `none` (match nothing), `any` (match everything) | `loaded` |
| `interface` | limit to one outgoing interface; empty for all | empty |
| `queue` | NFQUEUE number | `200` |
| `ipv6` | `true`, `false` | `true` |

Your own lists live in `/etc/zapret-linux/lists/` (`list-general-user.txt`,
`list-exclude-user.txt`, `ipset-exclude-user.txt`) and survive updates.
Keep them non-empty: nfqws treats an empty include list as "match everything".

## Files

| Path | |
|---|---|
| `/etc/zapret-linux/config` | settings |
| `/etc/zapret-linux/lists/` | user lists |
| `/var/lib/zapret-linux/flowseal/` | unpacked Flowseal release (strategies, lists, fake payloads) |
| `/var/lib/zapret-linux/nfqws` | nfqws binary |

## How the translation works

| Windows (winws) | Linux |
|---|---|
| `--wf-tcp`, `--wf-udp` | nftables `tcp/udp dport` sets queueing to nfqws |
| `--wf-l3` | which address families get rules |
| WinDivert LAN filter | `lan4`/`lan6` exclusion sets |
| `--wf-raw`, `--wf-raw-part` | rejected: arbitrary WinDivert filters |
| `--ssid-filter`, `--nlm-*`, `--wf-iface`, `--wf-save` | dropped with a warning |
| everything else | passed to nfqws unchanged |

`zapret show` prints the result for any strategy.

## Known limitations

- nfqws marks the packets it sends with fwmark bit `0x40000000`, and they
  bypass conntrack. Software whose own fwmark sets the same bit (Mullvad's
  `0x6d6f6c65` does) gets its packets untracked too. Upstream zapret has the
  same collision; pick another bit with care if you need both.
- One instance at a time: the service and `zapret run` share a lock.
- If the runner is killed with SIGKILL outside systemd, nfqws keeps running
  and holds the queue: `sudo pkill -x nfqws && sudo zapret firewall down`.

## Development

```sh
make test    # unit tests, golden files for all shipped strategies
make lint
make smoke   # end-to-end in a throwaway Docker container (own netns)
make golden  # after bumping Flowseal fixtures; review the diff
```

The smoke test never touches the host network: the container gets its own
network namespace and only the capabilities it needs, no `--privileged`.

## License

0BSD. Flowseal's strategies, lists and payloads in `internal/strategy/testdata`
are MIT-licensed by bol-van and Flowseal; see the LICENSE there.
