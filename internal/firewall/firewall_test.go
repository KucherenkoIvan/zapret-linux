package firewall

import (
	"flag"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/KucherenkoIvan/zapret-linux/internal/portlist"
)

var update = flag.Bool("update", false, "rewrite golden files")

func ports(t *testing.T, s string) portlist.List {
	t.Helper()
	l, err := portlist.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestRenderGolden(t *testing.T) {
	tests := map[string]Rules{
		"dualstack": {Table: "zapret_linux", Queue: 200, IPv4: true, IPv6: true,
			TCP: ports(t, "12,80,443,2053,2083,2087,2096,8443"), UDP: ports(t, "12,443,19294-19344,50000-50100")},
		"ipv4-udp-iface": {Table: "zapret_linux", Queue: 7, IPv4: true, Interface: "eth0",
			UDP: ports(t, "443")},
		// Flowseal 2.0 with YouTube WS on: whole TCP connections go out
		// through the queue, replies and UDP keep their budgets.
		"tcp-full": {Table: "zapret_linux", Queue: 200, IPv4: true, IPv6: true, TCPFull: true,
			TCP: ports(t, "12,80,443,2053,2083,2087,2096,8443"), UDP: ports(t, "12,443,19294-19344,50000-50100")},
	}
	for name, r := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := r.Render()
			if err != nil {
				t.Fatal(err)
			}
			path := "testdata/" + name + ".nft"
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test -update)", err)
			}
			if got != string(want) {
				t.Errorf("golden mismatch, got:\n%s", got)
			}
		})
	}
}

func TestRenderUDPOnlyHasNoReplyChain(t *testing.T) {
	got, err := Rules{Table: "t", Queue: 1, IPv4: true, UDP: ports(t, "443")}.Render()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "prenat") || strings.Contains(got, "ip6 daddr") {
		t.Errorf("unexpected rules:\n%s", got)
	}
}

func TestRenderRejects(t *testing.T) {
	ok := Rules{Table: "t", IPv4: true, TCP: ports(t, "443")}
	bad := map[string]func(r *Rules){
		"table injection": func(r *Rules) { r.Table = "t; flush ruleset" },
		"empty table":     func(r *Rules) { r.Table = "" },
		"iface injection": func(r *Rules) { r.Interface = `eth0" accept` },
		"no family":       func(r *Rules) { r.IPv4, r.IPv6 = false, false },
		"no ports":        func(r *Rules) { r.TCP = nil },
	}
	for name, mutate := range bad {
		r := ok
		mutate(&r)
		if _, err := r.Render(); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestRefusesOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("guard only applies off Linux")
	}
	if err := Remove("zapret_linux"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("Remove on %s: %v", runtime.GOOS, err)
	}
}
