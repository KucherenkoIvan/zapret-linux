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
	// File maps a placeholder path to a real one: dir is "BIN", "LISTS" or
	// "LUA", name is what follows the placeholder, e.g.
	// ("LISTS", "ipset-all.txt").
	File func(dir, name string) string
	// GameFilter, GameFilterTCP and GameFilterUDP are the port lists that
	// replace %GameFilter%, %GameFilterTCP% and %GameFilterUDP%. Flowseal
	// uses "12" when the filter is off, and so do we.
	GameFilter, GameFilterTCP, GameFilterUDP string
	// YoutubeWSOptions and YoutubeWSProfile replace the placeholders of the
	// same name (Flowseal 2.0+). Each is a piece of command line, several
	// arguments or none, written as service.bat has it.
	YoutubeWSOptions, YoutubeWSProfile string
}

// Resolved is a strategy ready for Linux: nfqws arguments plus the traffic
// the firewall has to hand to nfqws.
type Resolved struct {
	// Args are nfqws arguments. Queue number and fwmark are not included;
	// the runner adds them.
	Args []string
	// TCP and UDP are destination ports to queue, taken from --wf-tcp and
	// --wf-udp (zapret) or --wf-tcp-out and --wf-udp-out (zapret2).
	TCP, UDP portlist.List
	// TCPFull asks for every outgoing TCP packet of a connection, empty
	// ACKs included, not only the first ones (--wf-tcp-empty=1).
	TCPFull bool
	// IPv4 and IPv6 say which families to queue (--wf-l3, default both).
	IPv4, IPv6 bool
	// Files are every path the arguments reference, in order of appearance.
	Files []string
	// Warnings report Windows-only options that were dropped.
	Warnings []string
}

var (
	pathRef = regexp.MustCompile(`%(BIN|LISTS|LUA)%([^%,]*)`)
	// relRef is the other spelling service.bat uses for the same files:
	// paths relative to bin\, where winws2 runs.
	relRef   = regexp.MustCompile(`\.\.\\(lists|lua)\\([^%,\\]*)`)
	leftover = regexp.MustCompile(`%[^%\s]+%`)
)

// windowsOnly lists winws options with no nfqws equivalent that are safe to
// drop: they only narrow when winws is active, or tune WinDivert itself.
var windowsOnly = map[string]bool{
	"wf-iface":           true,
	"wf-save":            true,
	"wf-dup-check":       true,
	"wf-priority":        true,
	"wf-filter-loopback": true,
	"ssid-filter":        true,
	"ssid-filter-neg":    true,
	"nlm-filter":         true,
	"nlm-filter-neg":     true,
	"nlm-list":           true,
}

// optionalValue lists the options above that may come without a value, so
// the next argument is not theirs.
var optionalValue = map[string]bool{
	"nlm-list":     true,
	"wf-dup-check": true,
}

// Resolve substitutes placeholders and translates the WinDivert filter
// options into port lists.
func (s *Strategy) Resolve(env Env) (*Resolved, error) {
	vars := strings.NewReplacer(
		"%GameFilterTCP%", env.GameFilterTCP,
		"%GameFilterUDP%", env.GameFilterUDP,
		"%GameFilter%", env.GameFilter,
	)
	args := expand(s.Args, env)
	res := &Resolved{IPv4: true, IPv6: true}
	for i := 0; i < len(args); i++ {
		arg := vars.Replace(args[i])
		file := func(dir, name string) string {
			p := env.File(strings.ToUpper(dir), name)
			res.Files = append(res.Files, p)
			return p
		}
		arg = pathRef.ReplaceAllStringFunc(arg, func(m string) string {
			sub := pathRef.FindStringSubmatch(m)
			return file(sub[1], sub[2])
		})
		arg = relRef.ReplaceAllStringFunc(arg, func(m string) string {
			sub := relRef.FindStringSubmatch(m)
			return file(sub[1], sub[2])
		})
		if m := leftover.FindString(arg); m != "" {
			return nil, fmt.Errorf("%s: unknown variable %s in %q", s.Name, m, args[i])
		}

		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if !strings.HasPrefix(arg, "--") || (!strings.HasPrefix(name, "wf-") && !windowsOnly[name]) {
			res.Args = append(res.Args, seqIPID(arg))
			continue
		}
		if !hasValue && !optionalValue[name] {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("%s: --%s needs a value", s.Name, name)
			}
			i++
			value = vars.Replace(args[i])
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

// seqIPID replaces ip_id=zero in a zapret2 desync function with ip_id=seq.
//
// The zapret2 manual documents zero as system-dependent under "standard
// ipid". Windows replaces a zero IP ID with its own sequence and other
// systems send the zero. Flowseal targets Windows, where zero lets the
// system number every generated packet. nfqws2 sends what it is told, so
// every piece of a split ClientHello leaves with ID 0. On one network the
// third such packet of a connection never reached the server, and YouTube
// WS failed under every strategy while the same strategy worked on Windows.
//
// seq is the closest nfqws2 gets without the system's help. Copies made by
// repeats=N still share one ID. README.md has the details under "IP ID".
func seqIPID(arg string) string {
	if !strings.HasPrefix(arg, "--lua-desync=") {
		return arg
	}
	parts := strings.Split(arg, ":")
	for i, p := range parts {
		if p == "ip_id=zero" {
			parts[i] = "ip_id=seq"
		}
	}
	return strings.Join(parts, ":")
}

// expand replaces the placeholders that stand for several arguments. cmd
// substitutes them as text before it splits the line, so the value is
// tokenized the same way the .bat itself was.
func expand(args []string, env Env) []string {
	multi := strings.NewReplacer(
		"%YoutubeWSOptions%", env.YoutubeWSOptions,
		"%YoutubeWSProfile%", env.YoutubeWSProfile,
	)
	out := make([]string, 0, len(args))
	for _, a := range args {
		if r := multi.Replace(a); r != a {
			out = append(out, tokenize(r)...)
			continue
		}
		out = append(out, a)
	}
	return out
}

func (r *Resolved) applyWindowsOption(name, value string) error {
	switch name {
	case "wf-tcp", "wf-tcp-out", "wf-udp", "wf-udp-out":
		ports, err := portlist.Parse(value)
		if err != nil {
			return fmt.Errorf("--%s: %w", name, err)
		}
		if strings.HasPrefix(name, "wf-tcp") {
			r.TCP = r.TCP.Union(ports)
		} else {
			r.UDP = r.UDP.Union(ports)
		}
	case "wf-tcp-empty":
		switch value {
		case "0":
			r.TCPFull = false
		case "1":
			r.TCPFull = true
		default:
			return fmt.Errorf("--wf-tcp-empty: want 0 or 1, got %q", value)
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
		// --wf-raw* are arbitrary WinDivert expressions; --wf-*-in,
		// --wf-icmp-* and --wf-ipp-* ask for traffic no shipped strategy
		// needs, so there are no rules for them yet.
		return fmt.Errorf("--%s cannot be translated to nftables", name)
	}
	return nil
}
