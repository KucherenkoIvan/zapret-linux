// Package runner turns the config into a plan — nfqws arguments plus the
// firewall rules feeding it — and runs that plan.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/KucherenkoIvan/zapret-linux/internal/bundle"
	"github.com/KucherenkoIvan/zapret-linux/internal/config"
	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
	"github.com/KucherenkoIvan/zapret-linux/internal/firewall"
	"github.com/KucherenkoIvan/zapret-linux/internal/strategy"
)

// Table is the nftables table this tool owns. Nothing else is touched.
const Table = "zapret_linux"

// startupGrace is how long nfqws must stay up before the firewall starts
// feeding it; bad arguments make it exit well within this.
const startupGrace = 500 * time.Millisecond

// Plan is everything needed to run one strategy.
type Plan struct {
	Strategy *strategy.Strategy
	Resolved *strategy.Resolved
	Rules    firewall.Rules
	Nfqws    string
	Args     []string
}

// Build resolves the configured strategy against the installed bundle.
func Build(p config.Paths, c config.Config) (*Plan, error) {
	all, err := bundle.Strategies(p)
	if err != nil {
		return nil, err
	}
	s, err := strategy.Find(all, c.Strategy)
	if err != nil {
		return nil, err
	}
	env, err := bundle.Prepare(p, c)
	if err != nil {
		return nil, err
	}
	res, err := s.Resolve(env)
	if err != nil {
		return nil, err
	}
	if missing := bundle.MissingFiles(res.Files); len(missing) > 0 {
		return nil, fmt.Errorf("%s references missing files: %s", s.Name, strings.Join(missing, ", "))
	}
	if !res.IPv4 && !c.IPv6 {
		return nil, fmt.Errorf("%s is IPv6-only but ipv6=false", s.Name)
	}
	base := []string{
		fmt.Sprintf("--qnum=%d", c.Queue),
		fmt.Sprintf("%s=0x%08x", s.Engine.FwmarkOption(), firewall.DesyncMark),
	}
	if s.Engine == engine.Zapret2 {
		// Flowseal's blobs.lua opens the fake payloads by bare name; the
		// .bat files run winws2 from bin\ for that.
		base = append(base, "--chdir="+filepath.Join(p.Bundle(), "bin"))
	}
	return &Plan{
		Strategy: s,
		Resolved: res,
		Rules: firewall.Rules{
			Table:     Table,
			Queue:     c.Queue,
			TCP:       res.TCP,
			UDP:       res.UDP,
			TCPFull:   res.TCPFull,
			IPv4:      res.IPv4,
			IPv6:      res.IPv6 && c.IPv6,
			Interface: c.Interface,
		},
		Nfqws: p.Nfqws(s.Engine),
		Args:  append(base, res.Args...),
	}, nil
}

// Check asks nfqws to validate the arguments without running. nfqws2's
// --dry-run does not start Lua, so a second pass with --intercept=0 runs
// the init scripts (which load the fake payloads) and exits before the
// queue is bound.
func (pl *Plan) Check() error {
	passes := []string{"--dry-run"}
	if pl.Strategy.Engine == engine.Zapret2 {
		passes = append(passes, "--intercept=0")
	}
	for _, pass := range passes {
		out, err := exec.Command(pl.Nfqws, append([]string{pass}, pl.Args...)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s rejected %s: %w\n%s", pl.name(), pass, pl.Strategy.Name, err, lastLines(out, 5))
		}
	}
	return nil
}

// name is the binary's name, as ps and pkill see it.
func (pl *Plan) name() string { return pl.Strategy.Engine.Binary() }

// Run starts nfqws, installs the firewall rules once nfqws is up, and blocks
// until ctx is cancelled or nfqws exits. The rules are always removed on
// return; with "queue ... bypass" traffic flows untouched while nfqws is not
// listening, so neither ordering can cut connectivity.
func (pl *Plan) Run(ctx context.Context, stdout, stderr io.Writer) (err error) {
	cmd := exec.Command(pl.Nfqws, pl.Args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = childAttrs()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", pl.name(), err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	defer func() {
		if rmErr := firewall.Remove(pl.Rules.Table); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("remove firewall rules: %w", rmErr))
		}
	}()

	select {
	case werr := <-exited:
		return fmt.Errorf("%[1]s exited during startup: %[2]v (if it could not bind queue %[3]d, a stale one may hold it: pkill -x %[1]s)", pl.name(), werr, pl.Rules.Queue)
	case <-ctx.Done():
		return stop(cmd, exited)
	case <-time.After(startupGrace):
	}
	if err := pl.Rules.Apply(); err != nil {
		return errors.Join(err, stop(cmd, exited))
	}

	select {
	case werr := <-exited:
		return fmt.Errorf("%s exited: %v", pl.name(), werr)
	case <-ctx.Done():
		return stop(cmd, exited)
	}
}

// stop asks nfqws to quit, killing it if it does not within 5 seconds.
// nfqws drops root after startup, so signalling it needs CAP_KILL; without
// it we must not wait forever.
func stop(cmd *exec.Cmd, exited <-chan error) error {
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop nfqws (pid %d): %w", cmd.Process.Pid, err)
	}
	select {
	case <-exited:
		return nil
	case <-time.After(5 * time.Second):
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("kill nfqws (pid %d): %w", cmd.Process.Pid, err)
	}
	<-exited
	return errors.New("nfqws ignored SIGTERM, killed")
}

func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// RequireRoot fails unless the process may change the firewall.
func RequireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("needs root (nftables and NFQUEUE); rerun with sudo")
	}
	return nil
}

// ShellQuote renders argv for display, quoting what a shell would split.
func ShellQuote(argv []string) string {
	var b bytes.Buffer
	for i, a := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		if a != "" && !strings.ContainsAny(a, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
			b.WriteString(a)
			continue
		}
		b.WriteString("'" + strings.ReplaceAll(a, "'", `'\''`) + "'")
	}
	return b.String()
}
