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
	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
)

// winwsVersion matches the standalone version string winws.exe and
// winws2.exe embed, e.g. "v72.9" or "v1.0.5.2".
var winwsVersion = regexp.MustCompile(`(?m)^v\d+(?:\.\d+)+$`)

// FlowsealAssetName is the release tarball for a version.
func FlowsealAssetName(version string) string {
	return "zapret-discord-youtube-" + version + ".tar.gz"
}

// InstallFlowseal unpacks a Flowseal release into the bundle dir, replacing
// the previous one. It returns the zapret core its winws was built from:
// the engine, and the version read from the binary or versionOverride when
// set. Only strategies, service.bat (for its YouTube WS modes), lists, fake
// payloads, Lua scripts and test targets are kept; the Windows binaries are
// read for their version and dropped.
func InstallFlowseal(p config.Paths, version string, tarGz []byte, versionOverride string) (eng engine.Engine, coreVersion string, err error) {
	stage := p.Bundle() + ".new"
	if err := os.RemoveAll(stage); err != nil {
		return 0, "", err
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
		case dir == "" && base == bundle.ServiceBat:
			dst = base
		case dir == "" && strings.HasSuffix(base, ".bat") && !strings.HasPrefix(strings.ToLower(base), "service"):
			dst = base
			bats++
		// ".txt.backup" is the real ipset-all list: releases ship with the
		// ipset switched to "none".
		case dir == "lists/" && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".txt.backup")):
			dst = filepath.Join("lists", base)
		case dir == "bin/" && strings.HasSuffix(base, ".bin"):
			dst = filepath.Join("bin", base)
		case dir == "lua/" && strings.HasSuffix(base, ".lua"):
			dst = filepath.Join("lua", base)
		case dir == "utils/" && base == "targets.txt":
			dst = filepath.Join("utils", base)
		case dir == "bin/":
			e, ok := engine.FromWinws(base)
			// A release ships one winws; should both ever appear, the newer
			// engine is the one the strategies are written for.
			if !ok || (eng != 0 && e < eng) {
				return nil
			}
			b, err := io.ReadAll(io.LimitReader(r, maxDownload))
			if err != nil {
				return err
			}
			eng, coreVersion = e, ""
			if m := winwsVersion.FindAll(printableStrings(b), -1); len(m) == 1 {
				coreVersion = string(m[0])
			}
			return nil
		default:
			return nil
		}
		return writeFrom(filepath.Join(stage, dst), r, 0o644)
	})
	if err != nil {
		return 0, "", err
	}
	if bats == 0 {
		return 0, "", errors.New("archive has no strategies")
	}
	if eng == 0 {
		return 0, "", errors.New("archive has neither winws.exe nor winws2.exe")
	}
	if versionOverride != "" {
		coreVersion = versionOverride
	}
	if coreVersion == "" {
		return 0, "", fmt.Errorf("cannot tell which %s version %s is; pass --nfqws-version", eng.Name(), eng.Winws())
	}
	if err := os.WriteFile(filepath.Join(stage, bundle.VersionFile), []byte(version+"\n"), 0o644); err != nil {
		return 0, "", err
	}
	if err := os.WriteFile(filepath.Join(stage, bundle.CoreFile), []byte(bundle.CoreLine(eng, coreVersion)), 0o644); err != nil {
		return 0, "", err
	}
	return eng, coreVersion, swapDir(stage, p.Bundle())
}

// InstallNfqws extracts the engine's Linux binary for arch (a Go GOARCH)
// from an upstream release tarball.
func InstallNfqws(p config.Paths, eng engine.Engine, version, arch string, tarGz []byte) error {
	dir, ok := upstreamArch[arch]
	if !ok {
		return fmt.Errorf("no upstream %s build for %s", eng.Binary(), arch)
	}
	want := "binaries/" + dir + "/" + eng.Binary()
	found := false
	err := walkTarGz(tarGz, func(name string, r io.Reader) error {
		if _, rel, _ := strings.Cut(name, "/"); rel != want {
			return nil
		}
		found = true
		return writeFrom(p.Nfqws(eng), r, 0o755)
	})
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("archive has no %s", want)
	}
	return config.WriteFileAtomic(nfqwsVersionFile(p, eng), []byte(version+"\n"), 0o644)
}

// upstreamArch maps GOARCH to the binaries/ directory names of zapret and
// zapret2 releases.
var upstreamArch = map[string]string{
	"amd64":   "linux-x86_64",
	"386":     "linux-x86",
	"arm64":   "linux-arm64",
	"arm":     "linux-arm",
	"mips":    "linux-mips",
	"mipsle":  "linux-mipsel",
	"mips64":  "linux-mips64",
	"riscv64": "linux-riscv64",
}

// nfqwsVersionFile records the installed release next to the binary.
func nfqwsVersionFile(p config.Paths, eng engine.Engine) string {
	return p.Nfqws(eng) + ".version"
}

// NfqwsVersion returns the installed release of the engine's binary, or "".
func NfqwsVersion(p config.Paths, eng engine.Engine) string {
	b, err := os.ReadFile(nfqwsVersionFile(p, eng))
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
