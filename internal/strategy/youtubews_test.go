package strategy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func fixtureWS(t *testing.T) *YoutubeWS {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(fixtures2, "service.bat"))
	if err != nil {
		t.Fatal(err)
	}
	ws, err := ParseYoutubeWS(src)
	if err != nil || ws == nil {
		t.Fatalf("ParseYoutubeWS = %v, %v", ws, err)
	}
	return ws
}

func TestParseYoutubeWS(t *testing.T) {
	ws := fixtureWS(t)
	if want := []string{"disabled", "ws-fake", "ws-disorder", "ws-disorder2"}; !slices.Equal(ws.Names(), want) {
		t.Errorf("modes = %q, want %q", ws.Names(), want)
	}
	if ws.Default != "ws-disorder" {
		t.Errorf("default = %q", ws.Default)
	}

	options, profile, err := ws.Expand("ws-fake")
	if err != nil {
		t.Fatal(err)
	}
	// The mode's extra argument follows the common options.
	wantOptions := `--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua" --blob=gz:0x00000000`
	if options != wantOptions {
		t.Errorf("options = %s\nwant      %s", options, wantOptions)
	}
	if !strings.HasPrefix(profile, "--name=GooglevideoWS --filter-tcp=443 ") ||
		!strings.HasSuffix(profile, "--payload=tls_client_hello --lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero --new") {
		t.Errorf("profile = %s", profile)
	}

	if o, p, err := ws.Expand(YoutubeWSDisabled); err != nil || o != "" || p != "" {
		t.Errorf("disabled = %q, %q, %v", o, p, err)
	}
	if _, _, err := ws.Expand("ws-nope"); err == nil || !strings.Contains(err.Error(), "ws-disorder2") {
		t.Errorf("unknown mode: %v", err)
	}
}

func TestParseYoutubeWSAbsentOrBroken(t *testing.T) {
	old, err := os.ReadFile(filepath.Join(fixtures, "service.bat"))
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string][]byte{"flowseal 1.x": old, "no service.bat": nil} {
		if ws, err := ParseYoutubeWS(src); ws != nil || err != nil {
			t.Errorf("%s: %v, %v", name, ws, err)
		}
	}
	// A rewritten section must fail loudly, not run strategies without it.
	if _, err := ParseYoutubeWS([]byte("set \"YoutubeWSProfile=--new\"\r\n")); err == nil {
		t.Error("unreadable definitions: want error")
	}
	noDefault := strings.Replace(string(mustRead(t, filepath.Join(fixtures2, "service.bat"))),
		`set "YoutubeWSRequestedMode=ws-disorder"`, `set "YoutubeWSRequestedMode=ws-gone"`, 1)
	if _, err := ParseYoutubeWS([]byte(noDefault)); err == nil {
		t.Error("default mode that is not a mode: want error")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The switch changes both the arguments and what the firewall must queue.
func TestYoutubeWSModesResolve(t *testing.T) {
	all, _, err := LoadDir(fixtures2)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Find(all, "general")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range fixtureWS(t).Names() {
		res, err := s.Resolve(releaseEnv(t, fixtures2, mode))
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		on := mode != YoutubeWSDisabled
		if res.TCPFull != on {
			t.Errorf("%s: TCPFull = %t", mode, res.TCPFull)
		}
		if got := slices.Contains(res.Args, "--name=GooglevideoWS"); got != on {
			t.Errorf("%s: GooglevideoWS profile present = %t", mode, got)
		}
		if got := slices.Contains(res.Args, "--lua-init=@/z/lua/wssize-retry.lua"); got != on {
			t.Errorf("%s: wssize scripts loaded = %t", mode, got)
		}
		if got := slices.Contains(res.Args, "--blob=gz:0x00000000"); got != (mode == "ws-fake") {
			t.Errorf("%s: gz blob present = %t", mode, got)
		}
		// The strategy's own profiles are there either way.
		if !slices.Contains(res.Args, "--name=Domain Quic") {
			t.Errorf("%s: strategy profiles missing", mode)
		}
	}
}
