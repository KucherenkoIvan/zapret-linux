package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/KucherenkoIvan/zapret-linux/internal/bundle"
	"github.com/KucherenkoIvan/zapret-linux/internal/config"
)

// NfqwsVersionFile records the installed nfqws release next to the binary.
const NfqwsVersionFile = "nfqws.version"

// winwsVersion matches the standalone version string winws.exe embeds.
var winwsVersion = regexp.MustCompile(`(?m)^v\d+\.\d+(?:\.\d+)?$`)

// FlowsealAssetName is the release tarball for a version.
func FlowsealAssetName(version string) string {
	return "zapret-discord-youtube-" + version + ".tar.gz"
}

// ZapretAssetName is the upstream release tarball for a version.
func ZapretAssetName(version string) string {
	return "zapret-" + version + ".tar.gz"
}

// InstallFlowseal unpacks a Flowseal release into the bundle dir, replacing
// the previous one, and returns the zapret version its winws.exe was built
// from, or zapretOverride when set. Only strategies, lists, fake payloads
// and test targets are kept; the Windows binaries are read for their
// version and dropped.
func InstallFlowseal(p config.Paths, version string, tarGz []byte, zapretOverride string) (zapretVersion string, err error) {
	stage := p.Bundle() + ".new"
	if err := os.RemoveAll(stage); err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(stage) }()

	var bats int
	err = walkTarGz(tarGz, func(name string, r io.Reader) error {
		// Strip the top-level "zapret-discord-youtube-<v>/" directory.
		_, rel, ok := strings.Cut(name, "/")
		if !ok {
			return nil
		}
		dir, base := path.Split(rel)
		var dst string
		switch {
		case dir == "" && strings.HasSuffix(base, ".bat") && !strings.HasPrefix(strings.ToLower(base), "service"):
			dst = base
			bats++
		case dir == "lists/" && strings.HasSuffix(base, ".txt"):
			dst = filepath.Join("lists", base)
		case dir == "bin/" && strings.HasSuffix(base, ".bin"):
			dst = filepath.Join("bin", base)
		case dir == "utils/" && base == "targets.txt":
			dst = filepath.Join("utils", base)
		case dir == "bin/" && strings.EqualFold(base, "winws.exe"):
			b, err := io.ReadAll(io.LimitReader(r, maxDownload))
			if err != nil {
				return err
			}
			if m := winwsVersion.FindAll(printableStrings(b), -1); len(m) == 1 {
				zapretVersion = string(m[0])
			}
			return nil
		default:
			return nil
		}
		return writeFrom(filepath.Join(stage, dst), r, 0o644)
	})
	if err != nil {
		return "", err
	}
	if bats == 0 {
		return "", errors.New("archive has no strategies")
	}
	if zapretOverride != "" {
		zapretVersion = zapretOverride
	}
	if zapretVersion == "" {
		return "", errors.New("cannot tell which zapret version winws.exe is; pass --nfqws-version")
	}
	if err := os.WriteFile(filepath.Join(stage, bundle.VersionFile), []byte(version+"\n"), 0o644); err != nil {
		return "", err
	}
	return zapretVersion, swapDir(stage, p.Bundle())
}

// InstallNfqws extracts the nfqws binary for arch (a Go GOARCH) from an
// upstream zapret release tarball.
func InstallNfqws(p config.Paths, version, arch string, tarGz []byte) error {
	dir, ok := upstreamArch[arch]
	if !ok {
		return fmt.Errorf("no upstream nfqws build for %s", arch)
	}
	want := "binaries/" + dir + "/nfqws"
	found := false
	err := walkTarGz(tarGz, func(name string, r io.Reader) error {
		if _, rel, _ := strings.Cut(name, "/"); rel != want {
			return nil
		}
		found = true
		return writeFrom(p.Nfqws(), r, 0o755)
	})
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("archive has no %s", want)
	}
	return config.WriteFileAtomic(filepath.Join(p.State(), NfqwsVersionFile), []byte(version+"\n"), 0o644)
}

// upstreamArch maps GOARCH to zapret's binaries/ directory names.
var upstreamArch = map[string]string{
	"amd64":  "linux-x86_64",
	"386":    "linux-x86",
	"arm64":  "linux-arm64",
	"arm":    "linux-arm",
	"mips":   "linux-mips",
	"mipsle": "linux-mipsel",
	"mips64": "linux-mips64",
}

// NfqwsVersion returns the installed nfqws release, or "".
func NfqwsVersion(p config.Paths) string {
	b, err := os.ReadFile(filepath.Join(p.State(), NfqwsVersionFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func walkTarGz(tarGz []byte, fn func(name string, r io.Reader) error) error {
	gz, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		// Callers build destination paths from base names they accept, so
		// "../" in an entry name can never escape; reject it anyway.
		if slices.Contains(strings.Split(h.Name, "/"), "..") || strings.HasPrefix(h.Name, "/") {
			return fmt.Errorf("suspicious archive entry %q", h.Name)
		}
		if err := fn(h.Name, tr); err != nil {
			return err
		}
	}
}

// writeFrom writes atomically: nfqws re-reads lists while running, and a
// half-written binary must never be executed.
func writeFrom(dst string, r io.Reader, perm os.FileMode) error {
	b, err := io.ReadAll(io.LimitReader(r, maxDownload))
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(dst, b, perm)
}

// swapDir replaces dst with src, keeping dst intact if the swap fails.
func swapDir(src, dst string) error {
	old := dst + ".old"
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	// The swap succeeded; a leftover .old is removed by the next install.
	_ = os.RemoveAll(old)
	return nil
}

// printableStrings mimics strings(1): runs of 4+ printable ASCII bytes,
// one per line.
func printableStrings(b []byte) []byte {
	var out bytes.Buffer
	start := -1
	for i, c := range b {
		if c >= 0x20 && c < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 4 {
			out.Write(b[start:i])
			out.WriteByte('\n')
		}
		start = -1
	}
	if start >= 0 && len(b)-start >= 4 {
		out.Write(b[start:])
		out.WriteByte('\n')
	}
	return out.Bytes()
}
