// Package config holds the user's settings — the Linux counterpart of the
// state service.bat keeps in flag files, the registry and ipset-all.txt —
// and the filesystem layout.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
	"github.com/KucherenkoIvan/zapret-linux/internal/portlist"
)

// GameFilter modes, as in service.bat.
const (
	GameOff = "off"
	GameAll = "all"
	GameTCP = "tcp"
	GameUDP = "udp"
)

// Ipset modes, as in service.bat: the shipped list, a list that matches
// nothing, or an empty list that matches everything.
const (
	IpsetLoaded = "loaded"
	IpsetNone   = "none"
	IpsetAny    = "any"
)

// YoutubeWSDefault picks whatever mode the installed Flowseal release
// starts with. The other values are the mode names of that release's
// service.bat, "disabled" among them.
const YoutubeWSDefault = "default"

// youtubeWSMode is the shape service.bat accepts for a mode name.
var youtubeWSMode = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// ifaceName is what we accept as a Linux interface name: at most 15 bytes
// of a conservative charset that needs no quoting in nft or the config.
var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,15}$`)

// Config is the content of the config file.
type Config struct {
	Strategy      string
	GameFilter    string
	GameFilterTCP portlist.List
	GameFilterUDP portlist.List
	Ipset         string
	YoutubeWS     string
	Interface     string
	Queue         uint16
	IPv6          bool
}

// Default matches a fresh Flowseal install: releases ship with the ipset
// switched to "none" and the real list parked next to it.
func Default() Config {
	all, _ := portlist.Parse("1024-65535")
	return Config{
		Strategy:      "general",
		GameFilter:    GameOff,
		GameFilterTCP: all,
		GameFilterUDP: all,
		Ipset:         IpsetNone,
		YoutubeWS:     YoutubeWSDefault,
		Queue:         200,
		IPv6:          true,
	}
}

// Keys lists the settable keys in file order.
var Keys = []string{"strategy", "game_filter", "game_filter_tcp", "game_filter_udp", "ipset", "youtube_ws", "interface", "queue", "ipv6"}

// Set validates and assigns one key.
func (c *Config) Set(key, value string) error {
	value = strings.TrimSpace(value)
	switch key {
	case "strategy":
		if value == "" {
			return errors.New("strategy: empty")
		}
		c.Strategy = value
	case "game_filter":
		if !slices.Contains([]string{GameOff, GameAll, GameTCP, GameUDP}, value) {
			return fmt.Errorf("game_filter: want off, all, tcp or udp, got %q", value)
		}
		c.GameFilter = value
	case "game_filter_tcp", "game_filter_udp":
		l, err := portlist.Parse(value)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if key == "game_filter_tcp" {
			c.GameFilterTCP = l
		} else {
			c.GameFilterUDP = l
		}
	case "ipset":
		if !slices.Contains([]string{IpsetLoaded, IpsetNone, IpsetAny}, value) {
			return fmt.Errorf("ipset: want loaded, none or any, got %q", value)
		}
		c.Ipset = value
	case "youtube_ws":
		if !youtubeWSMode.MatchString(value) {
			return fmt.Errorf("youtube_ws: want default, disabled or a mode name, got %q", value)
		}
		c.YoutubeWS = value
	case "interface":
		if value != "" && !ifaceName.MatchString(value) {
			return fmt.Errorf("interface: invalid name %q", value)
		}
		c.Interface = value
	case "queue":
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return fmt.Errorf("queue: %w", err)
		}
		c.Queue = uint16(n)
	case "ipv6":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("ipv6: %w", err)
		}
		c.IPv6 = b
	default:
		return fmt.Errorf("unknown key %q (known: %s)", key, strings.Join(Keys, ", "))
	}
	return nil
}

// Get renders one key.
func (c *Config) Get(key string) (string, error) {
	switch key {
	case "strategy":
		return c.Strategy, nil
	case "game_filter":
		return c.GameFilter, nil
	case "game_filter_tcp":
		return c.GameFilterTCP.String(), nil
	case "game_filter_udp":
		return c.GameFilterUDP.String(), nil
	case "ipset":
		return c.Ipset, nil
	case "youtube_ws":
		return c.YoutubeWS, nil
	case "interface":
		return c.Interface, nil
	case "queue":
		return strconv.Itoa(int(c.Queue)), nil
	case "ipv6":
		return strconv.FormatBool(c.IPv6), nil
	}
	return "", fmt.Errorf("unknown key %q (known: %s)", key, strings.Join(Keys, ", "))
}

// GameFilterPorts returns the values for %GameFilter%, %GameFilterTCP% and
// %GameFilterUDP%, following service.bat's game_switch_status: a disabled
// side gets "12", a port nothing uses, so its profiles stay valid but idle.
func (c *Config) GameFilterPorts() (any, tcp, udp string) {
	const off = "12"
	switch c.GameFilter {
	case GameAll:
		return c.GameFilterTCP.String(), c.GameFilterTCP.String(), c.GameFilterUDP.String()
	case GameTCP:
		return c.GameFilterTCP.String(), c.GameFilterTCP.String(), off
	case GameUDP:
		return c.GameFilterUDP.String(), off, c.GameFilterUDP.String()
	}
	return off, off, off
}

// Load reads a config file. A missing file yields the defaults.
func Load(path string) (Config, error) {
	c := Default()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return c, fmt.Errorf("%s:%d: want key=value", path, n)
		}
		if err := c.Set(strings.TrimSpace(key), value); err != nil {
			return c, fmt.Errorf("%s:%d: %w", path, n, err)
		}
	}
	return c, sc.Err()
}

// Save writes the config atomically.
func (c *Config) Save(path string) error {
	var b strings.Builder
	b.WriteString("# zapret-linux configuration; edit with `zapret set <key> <value>`.\n")
	for _, k := range Keys {
		v, _ := c.Get(k)
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	return WriteFileAtomic(path, []byte(b.String()), 0o644)
}

// WriteFileAtomic writes via a temp file and rename, creating parent dirs.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Paths is the filesystem layout. Root prefixes every path; it is "/" in
// production and a temp dir in tests.
type Paths struct {
	Root string
}

// ConfigFile is the user's settings.
func (p Paths) ConfigFile() string { return p.join("etc/zapret-linux/config") }

// UserLists holds list-general-user.txt and friends; they survive updates.
func (p Paths) UserLists() string { return p.join("etc/zapret-linux/lists") }

// State is everything the tool downloads or generates.
func (p Paths) State() string { return p.join("var/lib/zapret-linux") }

// Bundle is the unpacked Flowseal release: *.bat, lists/, bin/, lua/.
func (p Paths) Bundle() string { return filepath.Join(p.State(), "flowseal") }

// Nfqws is the nfqws or nfqws2 binary matching the bundle's winws.
func (p Paths) Nfqws(e engine.Engine) string { return filepath.Join(p.State(), e.Binary()) }

// Generated holds files derived from settings, e.g. ipset mode stand-ins.
func (p Paths) Generated() string { return filepath.Join(p.State(), "generated") }

func (p Paths) join(rel string) string {
	root := p.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, rel)
}
