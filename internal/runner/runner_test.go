package runner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KucherenkoIvan/zapret-linux/internal/bundle"
	"github.com/KucherenkoIvan/zapret-linux/internal/config"
	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
)

func installRelease(t *testing.T, version string) config.Paths {
	t.Helper()
	p := config.Paths{Root: t.TempDir()}
	if err := os.CopyFS(p.Bundle(), os.DirFS("../strategy/testdata/flowseal-"+version)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Bundle(), bundle.VersionFile), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func installFixture(t *testing.T) config.Paths { return installRelease(t, "1.10.3") }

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
	if r.TCPFull {
		t.Error("zapret strategies never ask for whole connections")
	}
	if pl.Nfqws != p.Nfqws(engine.Zapret1) {
		t.Errorf("nfqws = %q", pl.Nfqws)
	}
}

// A Flowseal 2.0 strategy runs nfqws2: its own fwmark option, bin/ as the
// working directory for blobs.lua, and whole TCP connections while YouTube
// WS is on.
func TestBuildZapret2(t *testing.T) {
	p := installRelease(t, "2.0.0")
	c := config.Default()
	pl, err := Build(p, c)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--qnum=200", "--fwmark=0x40000000", "--chdir=" + filepath.Join(p.Bundle(), "bin")}
	if !slices.Equal(pl.Args[:3], want) {
		t.Errorf("args start with %q, want %q", pl.Args[:3], want)
	}
	if pl.Nfqws != p.Nfqws(engine.Zapret2) || filepath.Base(pl.Nfqws) != "nfqws2" {
		t.Errorf("nfqws = %q", pl.Nfqws)
	}
	if !pl.Rules.TCPFull || !slices.Contains(pl.Args, "--name=GooglevideoWS") {
		t.Errorf("default YouTube WS mode not applied: full=%t", pl.Rules.TCPFull)
	}
	if !slices.Contains(pl.Args, "--lua-init=@"+filepath.Join(p.Bundle(), "lua", "wssize-retry.lua")) {
		t.Errorf("service.bat's relative lua path not resolved: %q", pl.Args)
	}

	c.YoutubeWS = "disabled"
	pl, err = Build(p, c)
	if err != nil {
		t.Fatal(err)
	}
	if pl.Rules.TCPFull || slices.Contains(pl.Args, "--name=GooglevideoWS") {
		t.Error("youtube_ws=disabled still applies the profile")
	}

	c.YoutubeWS = "ws-nope"
	if _, err := Build(p, c); err == nil || !strings.Contains(err.Error(), "ws-disorder") {
		t.Errorf("unknown mode: %v", err)
	}
}

func TestBuildMissingLua(t *testing.T) {
	p := installRelease(t, "2.0.0")
	if err := os.Remove(filepath.Join(p.Bundle(), "lua", "zapret-antidpi.lua")); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(p, config.Default()); err == nil || !strings.Contains(err.Error(), "zapret-antidpi.lua") {
		t.Errorf("err = %v", err)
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
