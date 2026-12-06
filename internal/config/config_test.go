package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "config")
	c := Default()
	for k, v := range map[string]string{
		"strategy": "alt2", "game_filter": "udp", "game_filter_udp": "27000-27100,3478",
		"ipset": "any", "youtube_ws": "ws-fake", "interface": "wlan0", "queue": "7", "ipv6": "false",
	} {
		if err := c.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Strategy != "alt2" || got.GameFilter != "udp" || got.GameFilterUDP.String() != "3478,27000-27100" ||
		got.Ipset != "any" || got.YoutubeWS != "ws-fake" || got.Interface != "wlan0" || got.Queue != 7 || got.IPv6 {
		t.Errorf("round trip lost data: %+v", got)
	}
}

func TestLoadMissingIsDefault(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope"))
	// A fresh Flowseal install has the ipset switched off and picks its own
	// YouTube WS mode.
	if err != nil || c.Strategy != "general" || c.Queue != 200 || c.Ipset != IpsetNone || c.YoutubeWS != YoutubeWSDefault {
		t.Errorf("Load missing = %+v, %v", c, err)
	}
}

func TestLoadErrorsCarryLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("# c\nstrategy=alt\nipset=sometimes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), ":3:") {
		t.Errorf("err = %v, want line 3", err)
	}
}

func TestSetRejects(t *testing.T) {
	c := Default()
	for k, v := range map[string]string{
		"game_filter": "both", "game_filter_tcp": "0-10", "ipset": "x", "interface": "eth0;x", "game_filter_udp": "1,", "interface ": "x",
		"youtube_ws": "ws fake --new",
		"queue":      "70000", "ipv6": "maybe", "strategy": " ", "nope": "1",
	} {
		if err := c.Set(k, v); err == nil {
			t.Errorf("Set(%s, %q): want error", k, v)
		}
	}
}

func TestInterfaceNames(t *testing.T) {
	c := Default()
	for _, ok := range []string{"", "eth0", "wlp3s0", "br-1a2b3c4d5e6f", "veth.10", "wg0@x"} {
		if err := c.Set("interface", ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"eth0\nqueue=7", "eth 0", `a\b`, "пример", "sixteen-chars-xx", "a\"b"} {
		if err := c.Set("interface", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGameFilterPorts(t *testing.T) {
	c := Default()
	_ = c.Set("game_filter_udp", "27000-27100")
	for mode, want := range map[string][3]string{
		GameOff: {"12", "12", "12"},
		GameAll: {"1024-65535", "1024-65535", "27000-27100"},
		GameTCP: {"1024-65535", "1024-65535", "12"},
		GameUDP: {"27000-27100", "12", "27000-27100"},
	} {
		c.GameFilter = mode
		a, tcp, udp := c.GameFilterPorts()
		if [3]string{a, tcp, udp} != want {
			t.Errorf("%s: got %s %s %s, want %v", mode, a, tcp, udp, want)
		}
	}
}
