package strategy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/KucherenkoIvan/zapret-linux/internal/portlist"
)

// Env supplies the values service.bat would have set before running a
// strategy.
type Env struct {
	// File maps a placeholder path to a real one: dir is "BIN" or "LISTS",
	// name is what follows the placeholder, e.g. ("LISTS", "ipset-all.txt").
	File func(dir, name string) string
	// GameFilter, GameFilterTCP and GameFilterUDP are the port lists that
	// replace %GameFilter%, %GameFilterTCP% and %GameFilterUDP%. Flowseal
	// uses "12" when the filter is off, and so do we.
	GameFilter, GameFilterTCP, GameFilterUDP string
}

// Resolved is a strategy ready for Linux: nfqws arguments plus the traffic
// the firewall has to hand to nfqws.
type Resolved struct {
	// Args are nfqws arguments. Queue number and fwmark are not included;
	// the runner adds them.
	Args []string
	// TCP and UDP are destination ports to queue, taken from --wf-tcp and
	// --wf-udp.
	TCP, UDP portlist.List
	// IPv4 and IPv6 say which families to queue (--wf-l3, default both).
	IPv4, IPv6 bool
	// Files are every path the arguments reference, in order of appearance.
	Files []string
	// Warnings report Windows-only options that were dropped.
	Warnings []string
}

var (
	pathRef  = regexp.MustCompile(`%(BIN|LISTS)%([^%,]*)`)
	leftover = regexp.MustCompile(`%[^%\s]+%`)
)

// windowsOnly lists winws options with no nfqws equivalent that are safe to
// drop: they only narrow when winws is active.
var windowsOnly = map[string]bool{
	"wf-iface":    true,
	"wf-save":     true,
	"ssid-filter": true,
	"nlm-filter":  true,
	"nlm-list":    true,
}

// Resolve substitutes placeholders and translates the WinDivert filter
// options into port lists.
func (s *Strategy) Resolve(env Env) (*Resolved, error) {
	vars := strings.NewReplacer(
		"%GameFilterTCP%", env.GameFilterTCP,
		"%GameFilterUDP%", env.GameFilterUDP,
		"%GameFilter%", env.GameFilter,
	)
	res := &Resolved{IPv4: true, IPv6: true}
	for i := 0; i < len(s.Args); i++ {
		arg := vars.Replace(s.Args[i])
		arg = pathRef.ReplaceAllStringFunc(arg, func(m string) string {
			sub := pathRef.FindStringSubmatch(m)
			p := env.File(sub[1], sub[2])
			res.Files = append(res.Files, p)
			return p
		})
		if m := leftover.FindString(arg); m != "" {
			return nil, fmt.Errorf("%s: unknown variable %s in %q", s.Name, m, s.Args[i])
		}

		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if !strings.HasPrefix(arg, "--") || (!strings.HasPrefix(name, "wf-") && !windowsOnly[name]) {
			res.Args = append(res.Args, arg)
			continue
		}
		if !hasValue && name != "nlm-list" {
			if i+1 >= len(s.Args) {
				return nil, fmt.Errorf("%s: --%s needs a value", s.Name, name)
			}
			i++
			value = vars.Replace(s.Args[i])
		}
		if err := res.applyWindowsOption(name, value); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Name, err)
		}
	}
	if res.TCP.Empty() && res.UDP.Empty() {
		return nil, fmt.Errorf("%s: no --wf-tcp or --wf-udp, nothing to intercept", s.Name)
	}
	return res, nil
}

func (r *Resolved) applyWindowsOption(name, value string) error {
	switch name {
	case "wf-tcp", "wf-udp":
		ports, err := portlist.Parse(value)
		if err != nil {
			return fmt.Errorf("--%s: %w", name, err)
		}
		if name == "wf-tcp" {
			r.TCP = r.TCP.Union(ports)
		} else {
			r.UDP = r.UDP.Union(ports)
		}
	case "wf-l3":
		r.IPv4, r.IPv6 = false, false
		for f := range strings.SplitSeq(value, ",") {
			switch strings.TrimSpace(f) {
			case "ipv4":
				r.IPv4 = true
			case "ipv6":
				r.IPv6 = true
			default:
				return fmt.Errorf("--wf-l3: unknown family %q", f)
			}
		}
	case "wf-filter-lan":
		if value != "1" {
			r.Warnings = append(r.Warnings, "--wf-filter-lan="+value+" ignored: LAN destinations are never queued")
		}
	default:
		if windowsOnly[name] {
			r.Warnings = append(r.Warnings, "--"+name+" has no Linux equivalent, dropped")
			return nil
		}
		// --wf-raw and --wf-raw-part are arbitrary WinDivert expressions.
		return fmt.Errorf("--%s cannot be translated to nftables", name)
	}
	return nil
}
