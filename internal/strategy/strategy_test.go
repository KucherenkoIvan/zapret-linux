package strategy

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

const fixtures = "testdata/flowseal-1.10.3"

func TestTokenize(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{`a b  c`, []string{"a", "b", "c"}},
		{`--x="%BIN%a b.bin" --y`, []string{"--x=%BIN%a b.bin", "--y"}},
		{`"%BIN%winws.exe" --a`, []string{"%BIN%winws.exe", "--a"}},
		{`a "" b`, []string{"a", "", "b"}},
		{`a^&b "c^d"`, []string{"a&b", "c^d"}},
		{"a\tb", []string{"a", "b"}},
	}
	for _, tt := range tests {
		if got := tokenize(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("tokenize(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseContinuations(t *testing.T) {
	src := "@echo off\r\nset \"BIN=%~dp0bin\\\"\r\n" +
		"start \"zapret: %~n0\" /min \"%BIN%winws.exe\" --wf-tcp=443 ^\r\n" +
		"--filter-tcp=443 --new^\r\n" +
		"--x=1 ^^\r\n" +
		"--not-included\r\n"
	// "^ " at the end escapes a space and does not continue the line.
	trailing := "start \"\" \"winws.exe\" --wf-tcp=443 ^ \r\n--next\r\n"
	if s, err := Parse("t", []byte(trailing)); err != nil || !slices.Equal(s.Args, []string{"--wf-tcp=443", " "}) {
		t.Errorf("trailing caret-space: %q, %v", s.Args, err)
	}
	s, err := Parse("t", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	// "--new^" joins without a space, as cmd does; "^^" is a literal caret.
	want := []string{"--wf-tcp=443", "--filter-tcp=443", "--new--x=1", "^"}
	if !slices.Equal(s.Args, want) {
		t.Errorf("Args = %q, want %q", s.Args, want)
	}
}

func TestParseErrors(t *testing.T) {
	for name, src := range map[string]string{
		"no winws":   "@echo off\r\necho hi\r\n",
		"no args":    "start \"\" \"winws.exe\"\r\n",
		"glued name": "start \"\" C:\\x\\notwinws.exe.bak --a\r\n",
	} {
		if _, err := Parse(name, []byte(src)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"general":                      "general",
		"general (ALT)":                "alt",
		"general (ALT13)":              "alt13",
		"general (FAKE TLS AUTO ALT2)": "fake-tls-auto-alt2",
		"general (SIMPLE FAKE)":        "simple-fake",
		"My Strategy":                  "my-strategy",
	} {
		if got := Slug(in); got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadDirOrderAndFind(t *testing.T) {
	all, skipped, err := LoadDir(fixtures)
	if err != nil || len(skipped) > 0 {
		t.Fatal(err, skipped)
	}
	if len(all) != 22 {
		t.Fatalf("loaded %d strategies, want 22 (service.bat excluded)", len(all))
	}
	var names []string
	slugs := map[string]bool{}
	for _, s := range all {
		names = append(names, s.Name)
		if slugs[s.Slug] {
			t.Errorf("duplicate slug %q", s.Slug)
		}
		slugs[s.Slug] = true
	}
	// ALT2 sorts before ALT10, as in service.bat's menu.
	if i, j := slices.Index(names, "general (ALT2)"), slices.Index(names, "general (ALT10)"); i > j {
		t.Errorf("natural order broken: %q", names)
	}
	for _, q := range []string{"general (ALT2)", "general (ALT2).bat", "alt2", "ALT2", "GENERAL (alt2)"} {
		s, err := Find(all, q)
		if err != nil || s.Name != "general (ALT2)" {
			t.Errorf("Find(%q) = %v, %v", q, s, err)
		}
	}
	if _, err := Find(all, "nope"); err == nil {
		t.Error("Find(nope): want error")
	}
}

func testEnv(gameTCP, gameUDP string) Env {
	return Env{
		File:          func(dir, name string) string { return "/z/" + strings.ToLower(dir) + "/" + name },
		GameFilter:    gameTCP,
		GameFilterTCP: gameTCP,
		GameFilterUDP: gameUDP,
	}
}

// TestGolden pins the translation of every shipped strategy. Run with
// -update after a Flowseal bump and review the diff.
func TestGolden(t *testing.T) {
	all, _, err := LoadDir(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		t.Run(s.Slug, func(t *testing.T) {
			res, err := s.Resolve(testEnv("12", "12"))
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Warnings) > 0 {
				t.Errorf("unexpected warnings: %q", res.Warnings)
			}
			for _, a := range res.Args {
				if strings.HasPrefix(a, "--wf-") || strings.Contains(a, "%") {
					t.Errorf("untranslated arg %q", a)
				}
			}
			for _, f := range res.Files {
				dir, name := filepath.Split(strings.TrimPrefix(f, "/z/"))
				if _, err := os.Stat(filepath.Join(fixtures, dir, name)); err != nil && !strings.HasSuffix(name, "-user.txt") {
					t.Errorf("references a file Flowseal does not ship: %s", f)
				}
			}
			got := render(res)
			path := filepath.Join("testdata", "golden", s.Slug+".txt")
			if *update {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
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
				t.Errorf("golden mismatch for %s; run go test -update and review the diff\ngot:\n%s", s.Name, got)
			}
		})
	}
}

func render(r *Resolved) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tcp: %s\nudp: %s\nipv4: %t\nipv6: %t\n", r.TCP, r.UDP, r.IPv4, r.IPv6)
	for _, a := range r.Args {
		b.WriteString(a + "\n")
	}
	return b.String()
}

func TestGameFilterOn(t *testing.T) {
	all, _, err := LoadDir(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := Find(all, "general")
	res, err := s.Resolve(testEnv("1024-65535", "1024-65535"))
	if err != nil {
		t.Fatal(err)
	}
	// 2053..8443 and 19294-19344, 50000-50100 fold into the game range.
	if got := res.TCP.String(); got != "80,443,1024-65535" {
		t.Errorf("TCP = %s", got)
	}
	if got := res.UDP.String(); got != "443,1024-65535" {
		t.Errorf("UDP = %s", got)
	}
	if !slices.Contains(res.Args, "--filter-tcp=1024-65535") {
		t.Errorf("game filter profile not substituted: %q", res.Args)
	}
}

func TestResolveWindowsOptions(t *testing.T) {
	env := testEnv("12", "12")
	tests := []struct {
		args    []string
		wantErr bool
		check   func(*Resolved) string
	}{
		{args: []string{"--wf-tcp", "443", "--wf-l3=ipv4", "--x"}, check: func(r *Resolved) string {
			if r.TCP.String() != "443" || !r.IPv4 || r.IPv6 || !slices.Equal(r.Args, []string{"--x"}) {
				return fmt.Sprintf("%+v", r)
			}
			return ""
		}},
		{args: []string{"--wf-udp=443", "--wf-iface=1.0", "--ssid-filter=home"}, check: func(r *Resolved) string {
			if len(r.Warnings) != 2 || len(r.Args) != 0 {
				return fmt.Sprintf("%+v", r)
			}
			return ""
		}},
		{args: []string{"--wf-tcp=443", "--wf-raw=outbound"}, wantErr: true},
		{args: []string{"--wf-tcp=443", "--wf-l3=ipx"}, wantErr: true},
		{args: []string{"--wf-tcp=abc"}, wantErr: true},
		{args: []string{"--wf-tcp"}, wantErr: true},
		{args: []string{"--filter-tcp=443"}, wantErr: true},
		{args: []string{"--wf-tcp=443", "--hostlist=%FOO%x"}, wantErr: true},
	}
	for _, tt := range tests {
		r, err := (&Strategy{Name: "t", Args: tt.args}).Resolve(env)
		if (err != nil) != tt.wantErr {
			t.Errorf("%q: err = %v, wantErr %v", tt.args, err, tt.wantErr)
			continue
		}
		if tt.check != nil {
			if msg := tt.check(r); msg != "" {
				t.Errorf("%q: %s", tt.args, msg)
			}
		}
	}
}

func TestLoadDirSkipsNonStrategies(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"general.bat":           "start \"\" \"winws.exe\" --wf-tcp=443\r\n",
		"cloudflare_switch.bat": "@echo off\r\necho helper\r\n",
		"service.bat":           "not parsed",
		"notes.txt":             "ignored",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	all, skipped, err := LoadDir(dir)
	if err != nil || len(all) != 1 || len(skipped) != 1 {
		t.Errorf("all=%d skipped=%v err=%v", len(all), skipped, err)
	}
}
