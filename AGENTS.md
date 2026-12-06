# Agent instructions

zapret-linux runs Flowseal's zapret-discord-youtube Windows strategies on
Linux: it parses the `.bat` files, translates winws2 arguments to nfqws2
(winws to nfqws for Flowseal 1.x), and feeds it through nftables. See
README.md for the user-facing contract.

## Hard rules

1. **Never touch the host network stack.** No nft, pf, iptables, route,
   sysctl or DNS changes on the development machine. Anything that applies
   rules or binds NFQUEUE runs only inside `test/smoke.sh`'s container: own
   network namespace (never `--network host`), no `--privileged`, only the
   listed capabilities. `internal/firewall` refuses to run nft off Linux; keep
   that guard.
2. **Own exactly one table**: `inet zapret_linux`. Never flush the ruleset or
   touch other tables. Every queue rule keeps `bypass`.
3. **Flowseal's files are the source of truth.** Do not hand-maintain
   strategies; parse them. Mirror `service.bat` semantics (game filter "12",
   ipset modes, YouTube WS modes, user list placeholders) unless a deviation
   is documented.
4. **nfqws version follows winws.** `fetch` reads the engine and version
   from `winws2.exe` or `winws.exe`; do not pin a different default. Both
   engines stay supported: `internal/strategy/testdata` pins one Flowseal
   release of each.
5. **Downloads are untrusted.** Verify digests, extract only allowlisted
   names, build destination paths ourselves.

## Workflow

```sh
make test    # must pass before commit
make lint    # gofmt + go vet (host and GOOS=linux) + golangci-lint
make smoke   # after touching firewall/, runner/ or fetch/
make golden  # after updating testdata fixtures; review every diff line
```

Conventional commits, English everywhere, stdlib only unless there is a
strong reason.
