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

// ipsetStandIns replace ipset-all.txt per ipset mode, the way service.bat
// rewrites the file in place. 203.0.113.113 is TEST-NET-3: matches nothing.
var ipsetStandIns = map[string]string{
	config.IpsetNone: "203.0.113.113/32\n",
	config.IpsetAny:  "",
}

// VersionFile records which Flowseal release is unpacked.
const VersionFile = ".version"

// Version returns the unpacked Flowseal version, or "" if none.
func Version(p config.Paths) string {
	b, err := os.ReadFile(filepath.Join(p.Bundle(), VersionFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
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
	ipsetAll := filepath.Join(p.Bundle(), "lists", "ipset-all.txt")
	if content, ok := ipsetStandIns[c.Ipset]; ok {
		ipsetAll = filepath.Join(p.Generated(), "ipset-"+c.Ipset+".txt")
		if err := config.WriteFileAtomic(ipsetAll, []byte(content), 0o644); err != nil {
			return strategy.Env{}, err
		}
	}
	all, tcp, udp := c.GameFilterPorts()
	return strategy.Env{
		File: func(dir, name string) string {
			switch {
			case dir == "BIN":
				return filepath.Join(p.Bundle(), "bin", name)
			case name == "ipset-all.txt":
				return ipsetAll
			case strings.HasSuffix(name, "-user.txt"):
				return filepath.Join(p.UserLists(), name)
			}
			return filepath.Join(p.Bundle(), "lists", name)
		},
		GameFilter:    all,
		GameFilterTCP: tcp,
		GameFilterUDP: udp,
	}, nil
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
