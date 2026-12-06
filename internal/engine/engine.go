// Package engine names the zapret cores Flowseal has shipped. Releases up
// to 1.10 run winws.exe (zapret); 2.0 and later run winws2.exe (zapret2),
// whose strategies are Lua calls and whose Linux binary is nfqws2.
package engine

import "strings"

// Engine is a zapret generation.
type Engine int

const (
	// Zapret1 is bol-van/zapret: winws.exe on Windows, nfqws on Linux.
	Zapret1 Engine = 1
	// Zapret2 is bol-van/zapret2: winws2.exe on Windows, nfqws2 on Linux.
	Zapret2 Engine = 2
)

// All lists the engines, newest first: a release ships only one, and a
// stray old binary must not win.
var All = []Engine{Zapret2, Zapret1}

// Name is the upstream project name, "zapret" or "zapret2".
func (e Engine) Name() string {
	if e == Zapret2 {
		return "zapret2"
	}
	return "zapret"
}

// Winws is the Windows binary Flowseal's .bat files start.
func (e Engine) Winws() string {
	if e == Zapret2 {
		return "winws2.exe"
	}
	return "winws.exe"
}

// Binary is the Linux counterpart.
func (e Engine) Binary() string {
	if e == Zapret2 {
		return "nfqws2"
	}
	return "nfqws"
}

// Repo is the GitHub repository that publishes the Linux binary.
func (e Engine) Repo() string { return "bol-van/" + e.Name() }

// AssetName is the release tarball holding the binaries for a version tag.
func (e Engine) AssetName(version string) string {
	return e.Name() + "-" + version + ".tar.gz"
}

// FwmarkOption is the option that sets the mark on generated packets.
func (e Engine) FwmarkOption() string {
	if e == Zapret2 {
		return "--fwmark"
	}
	return "--dpi-desync-fwmark"
}

// FromWinws tells which engine an executable path belongs to. The match is
// on the whole file name, so "notwinws.exe.bak" is not one.
func FromWinws(path string) (Engine, bool) {
	base := strings.ToLower(path)
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	// Flowseal writes "%BIN%winws.exe": the placeholder ends in a backslash
	// once expanded, so the name follows the last '%' too.
	if i := strings.LastIndexByte(base, '%'); i >= 0 {
		base = base[i+1:]
	}
	for _, e := range All {
		if base == e.Winws() {
			return e, true
		}
	}
	return 0, false
}
