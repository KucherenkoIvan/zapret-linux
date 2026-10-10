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
		"zapret-discord-youtube-9.9/general.bat":            bat,
		"zapret-discord-youtube-9.9/general (ALT).bat":      bat,
		"zapret-discord-youtube-9.9/service.bat":            "menu",
		"zapret-discord-youtube-9.9/lists/list-general.txt": "discord.com\n",
		"zapret-discord-youtube-9.9/bin/stun.bin":           "\x00\x01",
		"zapret-discord-youtube-9.9/bin/winws.exe":          winws,
		"zapret-discord-youtube-9.9/bin/WinDivert64.sys":    "driver",
		"zapret-discord-youtube-9.9/utils/targets.txt":      "A = \"https://a\"\n",
		"zapret-discord-youtube-9.9/utils/test zapret.ps1":  "ps",
	})
}

func TestInstallFlowseal(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	winws := "MZ\x00\x00junk\x00github version %s (%s)\x00v72.9\x00more\x00"
	ver, err := InstallFlowseal(p, "9.9", flowsealArchive(t, winws), "")
	if err != nil {
		t.Fatal(err)
	}
	if ver != "v72.9" {
		t.Errorf("zapret version = %q", ver)
	}
	if bundle.Version(p) != "9.9" {
		t.Errorf("bundle version = %q", bundle.Version(p))
	}
	for _, f := range []string{"general.bat", "general (ALT).bat", "lists/list-general.txt", "bin/stun.bin", "utils/targets.txt"} {
		if _, err := os.Stat(filepath.Join(p.Bundle(), f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	for _, f := range []string{"service.bat", "bin/winws.exe", "bin/WinDivert64.sys", "utils/test zapret.ps1"} {
		if _, err := os.Stat(filepath.Join(p.Bundle(), f)); err == nil {
			t.Errorf("should not install %s", f)
		}
	}

	// A second install replaces the first and leaves no staging dirs.
	if _, err := InstallFlowseal(p, "10.0", flowsealArchive(t, winws), ""); err != nil {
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
		if _, err := InstallFlowseal(p, "9.9", flowsealArchive(t, winws), ""); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if bundle.Version(p) != "" {
		t.Error("failed install left a bundle behind")
	}
	// The override covers an undetectable version, and only that.
	if v, err := InstallFlowseal(p, "9.9", flowsealArchive(t, "MZ"), "v72.9"); err != nil || v != "v72.9" {
		t.Errorf("override: %q, %v", v, err)
	}
	broken := tarGz(t, map[string]string{"zapret-discord-youtube-9.9/readme.txt": "no strategies"})
	if _, err := InstallFlowseal(p, "9.10", broken, "v72.9"); err == nil {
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
	if _, err := InstallFlowseal(p, "9.9", archive, ""); err != nil {
		t.Fatal(err)
	}
}

func TestInstallRejectsTraversal(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	evil := tarGz(t, map[string]string{"x/../../etc/passwd.bat": "pwned"})
	if _, err := InstallFlowseal(p, "1", evil, ""); err == nil {
		t.Fatal("want error")
	}
}

func TestInstallNfqws(t *testing.T) {
	p := config.Paths{Root: t.TempDir()}
	archive := tarGz(t, map[string]string{
		"zapret-v72.9/binaries/linux-arm64/nfqws":  "ELF-arm64",
		"zapret-v72.9/binaries/linux-x86_64/nfqws": "ELF-amd64",
	})
	if err := InstallNfqws(p, "v72.9", "amd64", archive); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p.Nfqws())
	st, _ := os.Stat(p.Nfqws())
	if string(b) != "ELF-amd64" || st.Mode().Perm() != 0o755 {
		t.Errorf("nfqws = %q mode %v", b, st.Mode())
	}
	if NfqwsVersion(p) != "v72.9" {
		t.Errorf("version = %q", NfqwsVersion(p))
	}
	if err := InstallNfqws(p, "v72.9", "riscv64", archive); err == nil {
		t.Error("riscv64: want error")
	}
	if err := InstallNfqws(p, "v72.9", "386", archive); err == nil {
		t.Error("missing binary: want error")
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
