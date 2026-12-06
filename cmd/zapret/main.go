// Command zapret runs Flowseal's zapret-discord-youtube strategies on Linux
// with nfqws or nfqws2 and nftables.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/KucherenkoIvan/zapret-linux/internal/bundle"
	"github.com/KucherenkoIvan/zapret-linux/internal/config"
	"github.com/KucherenkoIvan/zapret-linux/internal/fetch"
	"github.com/KucherenkoIvan/zapret-linux/internal/firewall"
	"github.com/KucherenkoIvan/zapret-linux/internal/runner"
	"github.com/KucherenkoIvan/zapret-linux/internal/service"
)

// version is stamped at build time.
var version = "dev"

const usage = `zapret — Flowseal's zapret-discord-youtube strategies on Linux

Usage: zapret [--root DIR] <command> [args]

Setup:
  fetch [--version V] [--nfqws-version V] [--arch A]
                        download a Flowseal release and the nfqws or nfqws2
                        its winws was built from
  service install|remove|restart|status
                        run at boot via systemd

Strategies:
  strategies            list strategies (* marks the configured one)
  show [-s NAME]        print the nfqws command and nftables rules, change nothing
  check [-s NAME|--all] validate strategies with nfqws --dry-run
  run [-s NAME]         run in the foreground until Ctrl-C (needs root)

Settings:
  get [KEY]             print settings
  set KEY VALUE         change a setting and restart the service if it runs
                        keys: strategy, game_filter (off|all|tcp|udp),
                        game_filter_tcp, game_filter_udp (port ranges),
                        ipset (loaded|none|any),
                        youtube_ws (default|disabled|a mode from status),
                        interface, queue, ipv6

Other:
  status                versions, settings, service and firewall state
  firewall down         remove this tool's nftables table
  version
`

func main() {
	// nfqws drops root and must still read every list and payload: never
	// let a restrictive inherited umask (sudo keeps the user's) hide them.
	syscall.Umask(0o022)
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "zapret:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	global := flag.NewFlagSet("zapret", flag.ContinueOnError)
	global.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	root := global.String("root", envOr("ZAPRET_ROOT", "/"), "filesystem root (for testing)")
	if err := global.Parse(args); err != nil {
		return err
	}
	if global.NArg() == 0 {
		global.Usage()
		return errors.New("no command")
	}
	p := config.Paths{Root: *root}
	cmd, rest := global.Arg(0), global.Args()[1:]

	switch cmd {
	case "fetch":
		return cmdFetch(p, rest)
	case "strategies":
		return cmdStrategies(p)
	case "show":
		return cmdShow(p, rest)
	case "check":
		return cmdCheck(p, rest)
	case "run":
		return cmdRun(p, rest)
	case "get":
		return cmdGet(p, rest)
	case "set":
		return cmdSet(p, rest)
	case "status":
		return cmdStatus(p)
	case "firewall":
		return cmdFirewall(p, rest)
	case "service":
		return cmdService(p, rest)
	case "version":
		fmt.Println(version)
		return nil
	case "help", "-h", "--help":
		global.Usage()
		return nil
	}
	global.Usage()
	return fmt.Errorf("unknown command %q", cmd)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func cmdFetch(p config.Paths, args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	ver := fs.String("version", "", "Flowseal release tag (default: latest)")
	nfqwsVer := fs.String("nfqws-version", "", "zapret or zapret2 release to take nfqws from (default: the one Flowseal's winws is)")
	arch := fs.String("arch", runtime.GOARCH, "nfqws architecture (Go GOARCH)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	gh := fetch.NewGitHub()

	rel, err := gh.Release(ctx, fetch.FlowsealRepo, *ver)
	if err != nil {
		return err
	}
	asset, err := rel.Asset(fetch.FlowsealAssetName(rel.Tag))
	if err != nil {
		return err
	}
	fmt.Printf("Flowseal %s: downloading %s\n", rel.Tag, asset.Name)
	flowseal, err := gh.Download(ctx, asset)
	if err != nil {
		return err
	}
	eng, coreVer, err := fetch.InstallFlowseal(p, rel.Tag, flowseal, *nfqwsVer)
	if err != nil {
		return err
	}
	fmt.Printf("Flowseal %s installed into %s (%s is %s %s)\n", rel.Tag, p.Bundle(), eng.Winws(), eng.Name(), coreVer)

	if fetch.NfqwsVersion(p, eng) == coreVer {
		if _, err := os.Stat(p.Nfqws(eng)); err == nil {
			fmt.Printf("%s %s already installed\n", eng.Binary(), coreVer)
			return nil
		}
	}
	zrel, err := gh.Release(ctx, eng.Repo(), coreVer)
	if err != nil {
		return err
	}
	zasset, err := zrel.Asset(eng.AssetName(zrel.Tag))
	if err != nil {
		return err
	}
	fmt.Printf("%s %s: downloading %s\n", eng.Name(), zrel.Tag, zasset.Name)
	zdata, err := gh.Download(ctx, zasset)
	if err != nil {
		return err
	}
	if err := fetch.InstallNfqws(p, eng, zrel.Tag, *arch, zdata); err != nil {
		return err
	}
	fmt.Printf("%s %s (%s) installed as %s\n", eng.Binary(), zrel.Tag, *arch, p.Nfqws(eng))
	return nil
}

func cmdStrategies(p config.Paths) error {
	all, err := bundle.Strategies(p)
	if err != nil {
		return err
	}
	c, err := config.Load(p.ConfigFile())
	if err != nil {
		return err
	}
	rows := [][]string{{"", "SLUG", "NAME"}}
	for _, s := range all {
		mark := ""
		if s.Name == c.Strategy || s.Slug == c.Strategy {
			mark = "*"
		}
		rows = append(rows, []string{mark, s.Slug, s.Name})
	}
	return printTable(rows)
}

// strategyFlags parses -s/--strategy and, if allowed, --all.
func strategyFlags(name string, args []string, allowAll bool) (override string, all bool, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&override, "s", "", "strategy (default: configured)")
	fs.StringVar(&override, "strategy", "", "strategy (default: configured)")
	if allowAll {
		fs.BoolVar(&all, "all", false, "every strategy")
	}
	err = fs.Parse(args)
	return override, all, err
}

// buildPlan loads the config, applies a strategy override, and plans.
func buildPlan(p config.Paths, override string) (*runner.Plan, error) {
	c, err := config.Load(p.ConfigFile())
	if err != nil {
		return nil, err
	}
	if override != "" {
		c.Strategy = override
	}
	return runner.Build(p, c)
}

func cmdShow(p config.Paths, args []string) error {
	override, _, err := strategyFlags("show", args, false)
	if err != nil {
		return err
	}
	pl, err := buildPlan(p, override)
	if err != nil {
		return err
	}
	script, err := pl.Rules.Render()
	if err != nil {
		return err
	}
	fmt.Printf("# strategy: %s (%s)\n", pl.Strategy.Name, pl.Strategy.Slug)
	for _, w := range pl.Resolved.Warnings {
		fmt.Printf("# warning: %s\n", w)
	}
	fmt.Printf("\n# %s\n%s", pl.Strategy.Engine.Binary(), runner.ShellQuote([]string{pl.Nfqws}))
	for _, a := range pl.Args {
		fmt.Printf(" \\\n  %s", runner.ShellQuote([]string{a}))
	}
	fmt.Printf("\n\n# nftables (nft -f)\n%s", script)
	return nil
}

func cmdCheck(p config.Paths, args []string) error {
	override, checkAll, err := strategyFlags("check", args, true)
	if err != nil {
		return err
	}
	if !checkAll {
		pl, err := buildPlan(p, override)
		if err != nil {
			return err
		}
		if err := pl.Check(); err != nil {
			return err
		}
		fmt.Printf("ok   %s\n", pl.Strategy.Name)
		return nil
	}
	all, err := bundle.Strategies(p)
	if err != nil {
		return err
	}
	c, err := config.Load(p.ConfigFile())
	if err != nil {
		return err
	}
	var failed int
	for _, s := range all {
		c.Strategy = s.Name
		pl, err := runner.Build(p, c)
		if err == nil {
			err = pl.Check()
		}
		if err != nil {
			failed++
			fmt.Printf("FAIL %s: %v\n", s.Name, err)
			continue
		}
		fmt.Printf("ok   %s\n", s.Name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d strategies failed", failed, len(all))
	}
	return nil
}

func cmdRun(p config.Paths, args []string) error {
	if err := runner.RequireRoot(); err != nil {
		return err
	}
	override, _, err := strategyFlags("run", args, false)
	if err != nil {
		return err
	}
	pl, err := buildPlan(p, override)
	if err != nil {
		return err
	}
	for _, w := range pl.Resolved.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	lock, err := runner.Acquire(p)
	if err != nil {
		return err
	}
	defer lock.Release()
	// SIGHUP (closed SSH session) and SIGQUIT must clean up too; Go's
	// default for them exits without running deferred calls.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer cancel()
	fmt.Fprintf(os.Stderr, "running %s; Ctrl-C to stop\n", pl.Strategy.Name)
	return pl.Run(ctx, os.Stdout, os.Stderr)
}

func cmdGet(p config.Paths, args []string) error {
	c, err := config.Load(p.ConfigFile())
	if err != nil {
		return err
	}
	keys := config.Keys
	if len(args) > 0 {
		keys = args
	}
	for _, k := range keys {
		v, err := c.Get(k)
		if err != nil {
			return err
		}
		if len(args) == 1 {
			fmt.Println(v)
		} else {
			fmt.Printf("%s=%s\n", k, v)
		}
	}
	return nil
}

func cmdSet(p config.Paths, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: zapret set KEY VALUE")
	}
	c, err := config.Load(p.ConfigFile())
	if err != nil {
		return err
	}
	if err := c.Set(args[0], args[1]); err != nil {
		return err
	}
	// Refuse settings that cannot run, before they reach the service.
	if _, err := runner.Build(p, c); err != nil {
		return err
	}
	if err := c.Save(p.ConfigFile()); err != nil {
		return err
	}
	if runtime.GOOS == "linux" && service.Status(p) == "active" {
		fmt.Println("restarting service")
		return service.Restart()
	}
	return nil
}

func cmdStatus(p config.Paths) error {
	c, err := config.Load(p.ConfigFile())
	if err != nil {
		return err
	}
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	eng, _ := bundle.Core(p)
	rows := [][]string{
		{"zapret-linux", version},
		{"flowseal", or(bundle.Version(p), "not installed (zapret fetch)")},
		{eng.Binary(), or(fetch.NfqwsVersion(p, eng), "not installed (zapret fetch)")},
	}
	for _, k := range config.Keys {
		v, _ := c.Get(k)
		if k == "youtube_ws" {
			v = youtubeWSStatus(p, v)
		}
		rows = append(rows, []string{k, or(v, "-")})
	}
	if runtime.GOOS == "linux" {
		rows = append(rows, []string{"service", service.Status(p)})
		// nft cannot list tables without root; a failed list is not "absent".
		fw := "unknown (run as root to see)"
		if os.Geteuid() == 0 {
			fw = "not loaded"
			if firewall.Exists(runner.Table) {
				fw = "loaded (table inet " + runner.Table + ")"
			}
		}
		rows = append(rows, []string{"firewall", fw})
	}
	return printTable(rows)
}

// youtubeWSStatus spells out what the setting means for the installed
// release: the mode "default" picks, and the other modes on offer.
func youtubeWSStatus(p config.Paths, value string) string {
	ws, err := bundle.YoutubeWS(p)
	switch {
	case err != nil:
		return value + " (unreadable: " + err.Error() + ")"
	case ws == nil:
		return value + " (not in this Flowseal release)"
	case value == config.YoutubeWSDefault:
		value += " = " + ws.Default
	}
	return value + " (modes: " + strings.Join(ws.Names(), ", ") + ")"
}

func cmdFirewall(p config.Paths, args []string) error {
	if len(args) != 1 || args[0] != "down" {
		return errors.New("usage: zapret firewall down")
	}
	if err := runner.RequireRoot(); err != nil {
		return err
	}
	// Never pull the table from under a live run; the lock frees when the
	// run exits, however it exits.
	lock, err := runner.Acquire(p)
	if err != nil {
		return err
	}
	defer lock.Release()
	return firewall.Remove(runner.Table)
}

func cmdService(p config.Paths, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: zapret service install|remove|restart|status")
	}
	if args[0] == "status" {
		fmt.Println(service.Status(p))
		return nil
	}
	if err := runner.RequireRoot(); err != nil {
		return err
	}
	switch args[0] {
	case "install":
		c, err := config.Load(p.ConfigFile())
		if err != nil {
			return err
		}
		pl, err := runner.Build(p, c)
		if err != nil {
			return err
		}
		if err := pl.Check(); err != nil {
			return err
		}
		// Persist the config so the service and the user see the same file.
		if err := c.Save(p.ConfigFile()); err != nil {
			return err
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		return service.Install(p, exe)
	case "remove":
		return service.Remove(p)
	case "restart":
		return service.Restart()
	}
	return fmt.Errorf("unknown service command %q", args[0])
}

// printTable writes aligned columns to stdout.
func printTable(rows [][]string) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		if _, err := fmt.Fprintln(w, strings.Join(r, "\t")); err != nil {
			return err
		}
	}
	return w.Flush()
}
