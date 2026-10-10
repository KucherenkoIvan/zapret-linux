package runner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KucherenkoIvan/zapret-linux/internal/bundle"
	"github.com/KucherenkoIvan/zapret-linux/internal/config"
)

func installFixture(t *testing.T) config.Paths {
	t.Helper()
	p := config.Paths{Root: t.TempDir()}
	if err := os.CopyFS(p.Bundle(), os.DirFS("../strategy/testdata/flowseal-1.10.3")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Bundle(), bundle.VersionFile), []byte("1.10.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuild(t *testing.T) {
	p := installFixture(t)
	c := config.Default()
	c.Strategy = "alt2"
	c.Queue = 7
	c.IPv6 = false
	c.Interface = "wlan0"
	pl, err := Build(p, c)
	if err != nil {
		t.Fatal(err)
	}
	if pl.Strategy.Name != "general (ALT2)" {
		t.Errorf("strategy = %q", pl.Strategy.Name)
	}
	if !slices.Equal(pl.Args[:2], []string{"--qnum=7", "--dpi-desync-fwmark=0x40000000"}) {
		t.Errorf("args start with %q", pl.Args[:2])
	}
	r := pl.Rules
	if r.Table != Table || r.Queue != 7 || !r.IPv4 || r.IPv6 || r.Interface != "wlan0" || r.TCP.Empty() || r.UDP.Empty() {
		t.Errorf("rules = %+v", r)
	}
	if pl.Nfqws != p.Nfqws() {
		t.Errorf("nfqws = %q", pl.Nfqws)
	}
}

func TestBuildMissingFile(t *testing.T) {
	p := installFixture(t)
	if err := os.Remove(filepath.Join(p.Bundle(), "bin", "ACTIVE_DISCORD_UDP.bin")); err != nil {
		t.Fatal(err)
	}
	_, err := Build(p, config.Default())
	if err == nil || !strings.Contains(err.Error(), "ACTIVE_DISCORD_UDP.bin") {
		t.Errorf("err = %v", err)
	}
}

func TestShellQuote(t *testing.T) {
	got := ShellQuote([]string{"/x/nfqws", "--hostlist=/a b/c.txt", "--x=it's", ""})
	want := `/x/nfqws '--hostlist=/a b/c.txt' '--x=it'\''s' ''`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
