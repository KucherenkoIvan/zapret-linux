// Package bundle maps a Flowseal release on disk plus the user's config to
// the concrete files a strategy references.
package bundle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/KucherenkoIvan/zapret-linux/internal/config"
	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
	"github.com/KucherenkoIvan/zapret-linux/internal/strategy"
)

// userListDefaults are the files service.bat's load_user_lists creates.
// Placeholders keep them non-empty: nfqws treats an empty include list as
// "match everything".
var userListDefaults = map[string]string{
	"ipset-exclude-user.txt": "203.0.113.113/32\n",
	"list-general-user.txt":  "# Never leave this file empty\ndomain.example.abc\n",
	"list-exclude-user.txt":  "domain.example.abc\n",
}

// ipsetPlaceholder is the entry service.bat writes for ipset mode "none".
// 203.0.113.113 is TEST-NET-3: it matches nothing.
const ipsetPlaceholder = "203.0.113.113/32"

// ipsetStandIns replace ipset-all.txt per ipset mode, the way service.bat
// rewrites the file in place.
var ipsetStandIns = map[string]string{
	config.IpsetNone: ipsetPlaceholder + "\n",
	config.IpsetAny:  "",
}

// VersionFile records which Flowseal release is unpacked.
const VersionFile = ".version"

// CoreFile records the zapret core the release's winws is, as
// "<name> <version>", e.g. "zapret2 v1.0.7".
const CoreFile = ".core"

// ServiceBat is Flowseal's menu script. It is never run; the YouTube WS
// modes are read from it.
const ServiceBat = "service.bat"

// Version returns the unpacked Flowseal version, or "" if none.
func Version(p config.Paths) string {
	b, err := os.ReadFile(filepath.Join(p.Bundle(), VersionFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Core returns the engine and version of the unpacked release's winws. A
// bundle unpacked before the core was recorded is zapret with an unknown
// version: nothing else existed then.
func Core(p config.Paths) (engine.Engine, string) {
	b, _ := os.ReadFile(filepath.Join(p.Bundle(), CoreFile))
	name, version, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	for _, e := range engine.All {
		if e.Name() == name {
			return e, version
		}
	}
	return engine.Zapret1, ""
}

// CoreLine renders the content of CoreFile.
func CoreLine(e engine.Engine, version string) string {
	return e.Name() + " " + version + "\n"
}

// YoutubeWS returns the YouTube WS modes of the unpacked release, or nil if
// it has none (Flowseal 1.x).
func YoutubeWS(p config.Paths) (*strategy.YoutubeWS, error) {
	src, err := os.ReadFile(filepath.Join(p.Bundle(), ServiceBat))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return strategy.ParseYoutubeWS(src)
}

// Strategies lists the strategies of the unpacked release. Files that do
// not parse are reported on stderr and skipped.
func Strategies(p config.Paths) ([]*strategy.Strategy, error) {
	if Version(p) == "" {
		return nil, errors.New("no Flowseal release installed; run `zapret fetch`")
	}
	all, skipped, err := strategy.LoadDir(p.Bundle())
	for _, e := range skipped {
		fmt.Fprintf(os.Stderr, "warning: skipped %v\n", e)
	}
	return all, err
}

// Prepare creates missing user lists and the ipset stand-ins, and returns the
// environment to resolve strategies with.
func Prepare(p config.Paths, c config.Config) (strategy.Env, error) {
	if err := ensureUserLists(p.UserLists()); err != nil {
		return strategy.Env{}, err
	}
	var ipsetAll string
	if content, ok := ipsetStandIns[c.Ipset]; ok {
		ipsetAll = filepath.Join(p.Generated(), "ipset-"+c.Ipset+".txt")
		if err := config.WriteFileAtomic(ipsetAll, []byte(content), 0o644); err != nil {
			return strategy.Env{}, err
		}
	} else {
		var err error
		if ipsetAll, err = loadedIpset(p); err != nil {
			return strategy.Env{}, err
		}
	}
	wsOptions, wsProfile, err := youtubeWS(p, c.YoutubeWS)
	if err != nil {
		return strategy.Env{}, err
	}
	all, tcp, udp := c.GameFilterPorts()
	return strategy.Env{
		File: func(dir, name string) string {
			switch {
			case dir == "BIN":
				return filepath.Join(p.Bundle(), "bin", name)
			case dir == "LUA":
				return filepath.Join(p.Bundle(), "lua", name)
			case name == "ipset-all.txt":
				return ipsetAll
			case strings.HasSuffix(name, "-user.txt"):
				return filepath.Join(p.UserLists(), name)
			}
			return filepath.Join(p.Bundle(), "lists", name)
		},
		GameFilter:       all,
		GameFilterTCP:    tcp,
		GameFilterUDP:    udp,
		YoutubeWSOptions: wsOptions,
		YoutubeWSProfile: wsProfile,
	}, nil
}

// loadedIpset finds Flowseal's IP list for ipset mode "loaded". Releases
// ship switched to "none": ipset-all.txt holds the placeholder and the list
// waits in ipset-all.txt.backup, where service.bat's switch parks it.
func loadedIpset(p config.Paths) (string, error) {
	shipped := filepath.Join(p.Bundle(), "lists", "ipset-all.txt")
	if b, err := os.ReadFile(shipped); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" && !strings.Contains(s, ipsetPlaceholder) {
			return shipped, nil
		}
	}
	backup := shipped + ".backup"
	if _, err := os.Stat(backup); err == nil {
		return backup, nil
	}
	return "", errors.New("ipset=loaded, but the installed Flowseal release has no IP list; run `zapret fetch`, or `zapret set ipset none`")
}

// youtubeWS returns the values of %YoutubeWSOptions% and %YoutubeWSProfile%
// for the configured mode.
func youtubeWS(p config.Paths, mode string) (options, profile string, err error) {
	if mode == strategy.YoutubeWSDisabled {
		return "", "", nil
	}
	ws, err := YoutubeWS(p)
	if err != nil {
		return "", "", fmt.Errorf("%w; `zapret set youtube_ws disabled` runs without it", err)
	}
	if ws == nil {
		if mode == config.YoutubeWSDefault {
			return "", "", nil
		}
		return "", "", fmt.Errorf("youtube_ws=%s, but the installed Flowseal release has no YouTube WS; use `zapret set youtube_ws default`", mode)
	}
	if mode == config.YoutubeWSDefault {
		mode = ws.Default
	}
	return ws.Expand(mode)
}

func ensureUserLists(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, content := range userListDefaults {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return fmt.Errorf("create user list: %w", err)
		}
	}
	return nil
}

// MissingFiles returns referenced files that do not exist, so a broken
// bundle fails before the firewall is touched.
func MissingFiles(files []string) []string {
	var missing []string
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			missing = append(missing, f)
		}
	}
	return missing
}
