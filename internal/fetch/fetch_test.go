package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KucherenkoIvan/zapret-linux/internal/bundle"
	"github.com/KucherenkoIvan/zapret-linux/internal/config"
	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
)

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const bat = "start \"z\" /min \"%BIN%winws.exe\" --wf-tcp=443 --filter-tcp=443 --dpi-desync=fake\r\n"

func flowsealArchive(t *testing.T, winws string) []byte {
	return tarGz(t, map[string]string{
		"zapret-discord-youtube-9.9/general.bat":                bat,
		"zapret-discord-youtube-9.9/general (ALT).bat":          bat,
		"zapret-discord-youtube-9.9/service.bat":                "menu",
		"zapret-discord-youtube-9.9/lists/list-general.txt":     "discord.com\n",
		"zapret-discord-youtube-9.9/lists/ipset-all.txt":        "203.0.113.113/32\n",
		"zapret-discord-youtube-9.9/lists/ipset-all.txt.backup": "1.0.0.0/24\n",
		"zapret-discord-youtube-9.9/lists/notes.md":             "not a list",
		"zapret-discord-youtube-9.9/bin/stun.bin":               "\x00\x01",
		"zapret-discord-youtube-9.9/bin/winws.exe":              winws,
		"zapret-discord-youtube-9.9/bin/WinDivert64.sys":        "driver",
		"zapret-discord-youtube-9.9/utils/targets.txt":          "A = \"https://a\"\n",
		"zapret-discord-youtube-9.9/utils/test zapret.ps1":      "ps",
	})
}

func TestInstallFlowseal(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	winws := "MZ\x00\x00junk\x00github version %s (%s)\x00v72.9\x00more\x00"
	eng, ver, err := InstallFlowseal(p, "9.9", flowsealArchive(t, winws), "")
	if err != nil {
		t.Fatal(err)
	}
	if eng != engine.Zapret1 || ver != "v72.9" {
		t.Errorf("core = %d %q", eng, ver)
	}
	if e, v := bundle.Core(p); e != eng || v != ver {
		t.Errorf("recorded core = %d %q", e, v)
	}
	if bundle.Version(p) != "9.9" {
		t.Errorf("bundle version = %q", bundle.Version(p))
	}
	// service.bat is kept for its YouTube WS modes; the .backup is the real
	// IP list.
	for _, f := range []string{"general.bat", "general (ALT).bat", "service.bat", "lists/list-general.txt", "lists/ipset-all.txt.backup", "bin/stun.bin", "utils/targets.txt"} {
		if _, err := os.Stat(filepath.Join(p.Bundle(), f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	for _, f := range []string{"lists/notes.md", "bin/winws.exe", "bin/WinDivert64.sys", "utils/test zapret.ps1"} {
		if _, err := os.Stat(filepath.Join(p.Bundle(), f)); err == nil {
			t.Errorf("should not install %s", f)
		}
	}

	// A second install replaces the first and leaves no staging dirs.
	if _, _, err := InstallFlowseal(p, "10.0", flowsealArchive(t, winws), ""); err != nil {
		t.Fatal(err)
	}
	if bundle.Version(p) != "10.0" {
		t.Errorf("bundle version after update = %q", bundle.Version(p))
	}
	entries, _ := os.ReadDir(p.State())
	if len(entries) != 1 {
		t.Errorf("leftovers in state dir: %v", entries)
	}
}

func TestInstallFlowsealNeedsVersion(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	for name, winws := range map[string]string{
		"none":      "MZ no version here",
		"ambiguous": "x\x00v72.9\x00y\x00v71.1\x00",
	} {
		if _, _, err := InstallFlowseal(p, "9.9", flowsealArchive(t, winws), ""); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if bundle.Version(p) != "" {
		t.Error("failed install left a bundle behind")
	}
	// The override covers an undetectable version, and only that.
	if _, v, err := InstallFlowseal(p, "9.9", flowsealArchive(t, "MZ"), "v72.9"); err != nil || v != "v72.9" {
		t.Errorf("override: %q, %v", v, err)
	}
	broken := tarGz(t, map[string]string{"zapret-discord-youtube-9.9/readme.txt": "no strategies"})
	if _, _, err := InstallFlowseal(p, "9.10", broken, "v72.9"); err == nil {
		t.Error("override must not hide other install errors")
	}
	if bundle.Version(p) != "9.9" {
		t.Errorf("bundle version = %q after failed install", bundle.Version(p))
	}
}

func TestInstallAllowsDotsInNames(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	archive := tarGz(t, map[string]string{
		"zapret-discord-youtube-9.9/general.bat":         bat,
		"zapret-discord-youtube-9.9/lists/odd..name.txt": "x\n",
		"zapret-discord-youtube-9.9/bin/winws.exe":       "\x00v72.9\x00",
	})
	if _, _, err := InstallFlowseal(p, "9.9", archive, ""); err != nil {
		t.Fatal(err)
	}
}

const bat2 = "start \"z\" /min \"%BIN%winws2.exe\" --wf-tcp-out=443 ^\r\n\r\n--lua-init=@\"%LUA%zapret-lib.lua\" --filter-tcp=443 --lua-desync=fake\r\n"

// Flowseal 2.0 ships winws2.exe (zapret2) and a lua/ directory.
func TestInstallFlowsealZapret2(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	files := map[string]string{
		"zapret-discord-youtube-2.0/general.bat":         bat2,
		"zapret-discord-youtube-2.0/service.bat":         "menu",
		"zapret-discord-youtube-2.0/lua/zapret-lib.lua":  "-- lib",
		"zapret-discord-youtube-2.0/lua/readme.txt":      "not lua",
		"zapret-discord-youtube-2.0/bin/quic.bin":        "\x00",
		"zapret-discord-youtube-2.0/bin/winws2.exe":      "MZ\x00github version %s (%s) lua_compat_ver %u\x00v1.0.5.2\x00LuaJIT 2.1.1756211046\x00",
		"zapret-discord-youtube-2.0/bin/cygwin1.dll":     "dll",
		"zapret-discord-youtube-2.0/lua/sub/nested.lua":  "-- not at the top of lua/",
		"zapret-discord-youtube-2.0/utils/targets.txt":   "A = \"https://a\"\n",
		"zapret-discord-youtube-2.0/lists/ipset-all.txt": "203.0.113.113/32\n",
	}
	eng, ver, err := InstallFlowseal(p, "2.0", tarGz(t, files), "")
	if err != nil {
		t.Fatal(err)
	}
	if eng != engine.Zapret2 || ver != "v1.0.5.2" {
		t.Errorf("core = %d %q", eng, ver)
	}
	if e, v := bundle.Core(p); e != engine.Zapret2 || v != "v1.0.5.2" {
		t.Errorf("recorded core = %d %q", e, v)
	}
	if _, err := os.Stat(filepath.Join(p.Bundle(), "lua", "zapret-lib.lua")); err != nil {
		t.Error("lua script not installed")
	}
	for _, f := range []string{"lua/readme.txt", "lua/sub/nested.lua", "bin/winws2.exe", "bin/cygwin1.dll"} {
		if _, err := os.Stat(filepath.Join(p.Bundle(), f)); err == nil {
			t.Errorf("should not install %s", f)
		}
	}

	// Both binaries in one archive: the strategies are for the newer one.
	files["zapret-discord-youtube-2.0/bin/winws.exe"] = "\x00v72.9\x00"
	if eng, ver, err := InstallFlowseal(p, "2.0", tarGz(t, files), ""); err != nil || eng != engine.Zapret2 || ver != "v1.0.5.2" {
		t.Errorf("both binaries: %d %q %v", eng, ver, err)
	}
	delete(files, "zapret-discord-youtube-2.0/bin/winws.exe")
	delete(files, "zapret-discord-youtube-2.0/bin/winws2.exe")
	if _, _, err := InstallFlowseal(p, "2.1", tarGz(t, files), "v1.0.7"); err == nil {
		t.Error("no winws at all: want error, the override names a version, not an engine")
	}
}

// A bundle unpacked by a version that did not record the core is zapret.
func TestCoreOfOldBundle(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	if e, v := bundle.Core(p); e != engine.Zapret1 || v != "" {
		t.Errorf("core = %d %q", e, v)
	}
}

func TestInstallRejectsTraversal(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	evil := tarGz(t, map[string]string{"x/../../etc/passwd.bat": "pwned"})
	if _, _, err := InstallFlowseal(p, "1", evil, ""); err == nil {
		t.Fatal("want error")
	}
}

func TestInstallNfqws(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	archive := tarGz(t, map[string]string{
		"zapret-v72.9/binaries/linux-arm64/nfqws":  "ELF-arm64",
		"zapret-v72.9/binaries/linux-x86_64/nfqws": "ELF-amd64",
	})
	if err := InstallNfqws(p, engine.Zapret1, "v72.9", "amd64", archive); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p.Nfqws(engine.Zapret1))
	st, _ := os.Stat(p.Nfqws(engine.Zapret1))
	if string(b) != "ELF-amd64" || st.Mode().Perm() != 0o755 {
		t.Errorf("nfqws = %q mode %v", b, st.Mode())
	}
	if NfqwsVersion(p, engine.Zapret1) != "v72.9" {
		t.Errorf("version = %q", NfqwsVersion(p, engine.Zapret1))
	}
	if err := InstallNfqws(p, engine.Zapret1, "v72.9", "s390x", archive); err == nil {
		t.Error("s390x: want error")
	}
	if err := InstallNfqws(p, engine.Zapret1, "v72.9", "386", archive); err == nil {
		t.Error("missing binary: want error")
	}
}

// nfqws2 installs next to nfqws, each with its own version record.
func TestInstallNfqws2(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	archive := tarGz(t, map[string]string{
		"zapret2-v1.0.7/binaries/linux-arm64/nfqws2": "ELF2-arm64",
		"zapret2-v1.0.7/binaries/linux-arm64/mdig":   "other tool",
		"zapret2-v1.0.7/binaries/linux-arm64/nfqws":  "wrong generation",
	})
	if err := InstallNfqws(p, engine.Zapret2, "v1.0.7", "arm64", archive); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p.Nfqws(engine.Zapret2)); string(b) != "ELF2-arm64" || filepath.Base(p.Nfqws(engine.Zapret2)) != "nfqws2" {
		t.Errorf("nfqws2 = %q at %s", b, p.Nfqws(engine.Zapret2))
	}
	if v1, v2 := NfqwsVersion(p, engine.Zapret1), NfqwsVersion(p, engine.Zapret2); v1 != "" || v2 != "v1.0.7" {
		t.Errorf("versions: nfqws %q, nfqws2 %q", v1, v2)
	}
	if _, err := os.Stat(p.Nfqws(engine.Zapret1)); err == nil {
		t.Error("nfqws2 install wrote an nfqws binary")
	}
}

func TestGitHubDownloadVerifiesDigest(t *testing.T) {
	payload := []byte("release bytes")
	sum := sha256.Sum256(payload)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			_ = json.NewEncoder(w).Encode(Release{Tag: "1.0", Assets: []Asset{{Name: "a.tar.gz", URL: "http://" + r.Host + "/dl", Digest: digest}}})
		case "/dl":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	g := &GitHub{HTTP: srv.Client(), API: srv.URL}
	ctx := context.Background()

	rel, err := g.Release(ctx, "o/r", "")
	if err != nil || rel.Tag != "1.0" {
		t.Fatalf("Release = %+v, %v", rel, err)
	}
	a, err := rel.Asset("a.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := g.Download(ctx, a); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Download = %q, %v", got, err)
	}

	tampered := a
	tampered.Digest = "sha256:" + strings.Repeat("0", 64)
	if _, err := g.Download(ctx, tampered); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("tampered: %v", err)
	}
	unsigned := a
	unsigned.Digest = ""
	if _, err := g.Download(ctx, unsigned); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("no digest: %v", err)
	}
	if _, err := g.Release(ctx, "o/r", "nope"); err == nil {
		t.Error("missing tag: want error")
	}
}
