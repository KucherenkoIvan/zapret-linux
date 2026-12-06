// Package firewall renders and applies the nftables ruleset that hands the
// first packets of matching connections to nfqws.
//
// The rules mirror upstream zapret's postnat mode: outgoing packets are
// queued after source NAT (so forwarded traffic, e.g. a phone or a
// container behind this machine, is seen with its public address), replies
// before destination NAT, and packets nfqws generates itself are excluded
// from queueing. Those it derives from an outgoing packet also skip
// conntrack.
package firewall

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"github.com/KucherenkoIvan/zapret-linux/internal/portlist"
)

// DesyncMark is the fwmark nfqws puts on packets it sends (nfqws's own
// default). Rules skip marked packets so nfqws never sees its own output.
const DesyncMark = 0x40000000

// PostnatMark tags a packet queued after source NAT (upstream's
// DESYNC_MARK_POSTNAT). nfqws copies the mark of the packet it works on to
// what it sends, so its fakes and segments carry both bits and bypass
// conntrack: they already have the translated address. A packet it builds
// without the bit must stay tracked. That is the reset Flowseal's YouTube WS
// sends to the client: for a client behind this machine only conntrack can
// translate it back and forward it.
const PostnatMark = 0x20000000

// Packet budgets per connection, upstream's defaults: strategies only act on
// the first packets, and queueing a whole stream would cost CPU for nothing.
// Rules.TCPFull lifts the outgoing TCP budget.
const (
	tcpPacketsOut = 9
	tcpPacketsIn  = 3
	udpPacketsOut = 9
)

// Destinations that are never queued, as winws does by default
// (--wf-filter-lan=1): loopback, private, link-local, Teredo, multicast,
// plus CGNAT so VPN overlays like Tailscale are left alone.
var (
	lan4 = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3"}
	lan6 = []string{"::/127", "2001::/32", "fc00::/7", "fe80::/10", "ff00::/8"}
)

// Rules describes what to queue.
type Rules struct {
	// Table is the nftables table name, created in the inet family.
	Table string
	Queue uint16
	TCP   portlist.List
	UDP   portlist.List
	// TCPFull queues every outgoing TCP packet of a connection instead of
	// the first ones, for strategies that keep rewriting a flow (winws2's
	// --wf-tcp-empty=1). Every outgoing packet then takes a trip through
	// user space.
	TCPFull bool
	IPv4    bool
	IPv6    bool
	// Interface limits queueing to one outgoing interface; empty means all.
	Interface string
}

// Render returns an nft script that atomically replaces the table.
func (r Rules) Render() (string, error) {
	if r.Table == "" || strings.ContainsAny(r.Table, " \t\n;{}\"") {
		return "", fmt.Errorf("invalid table name %q", r.Table)
	}
	if strings.ContainsAny(r.Interface, " \t\n;{}\"") {
		return "", fmt.Errorf("invalid interface name %q", r.Interface)
	}
	if !r.IPv4 && !r.IPv6 {
		return "", errors.New("neither IPv4 nor IPv6 enabled")
	}
	if r.TCP.Empty() && r.UDP.Empty() {
		return "", errors.New("no ports to queue")
	}

	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	queue := fmt.Sprintf("counter queue num %d bypass", r.Queue)
	queueOut := fmt.Sprintf("meta mark set meta mark | 0x%08x %s", PostnatMark, queue)
	var oif, iif string
	if r.Interface != "" {
		oif = fmt.Sprintf("oifname %q ", r.Interface)
		iif = fmt.Sprintf("iifname %q ", r.Interface)
	}
	families := []family{{r.IPv4, "ip", "lan4"}, {r.IPv6, "ip6", "lan6"}}
	tcpOut := fmt.Sprintf("ct original packets 1-%d ", tcpPacketsOut)
	if r.TCPFull {
		tcpOut = ""
	}

	// Declaring the table before deleting it makes the delete safe when the
	// table is absent; the whole script is one transaction.
	w("table inet %s", r.Table)
	w("delete table inet %s", r.Table)
	w("table inet %s {", r.Table)
	w("\tset lan4 {\n\t\ttype ipv4_addr; flags interval;\n\t\telements = { %s }\n\t}", strings.Join(lan4, ", "))
	w("\tset lan6 {\n\t\ttype ipv6_addr; flags interval;\n\t\telements = { %s }\n\t}", strings.Join(lan6, ", "))
	w("")
	w("\tchain postnat {")
	w("\t\ttype filter hook postrouting priority srcnat + 1; policy accept;")
	w("\t\tmeta mark & 0x%08x != 0 return", DesyncMark)
	for _, f := range families {
		if !f.on {
			continue
		}
		if !r.TCP.Empty() {
			w("\t\t%stcp dport { %s } %s%s daddr != @%s %s", oif, nftPorts(r.TCP), tcpOut, f.match, f.set, queueOut)
		}
		if !r.UDP.Empty() {
			w("\t\t%sudp dport { %s } ct original packets 1-%d %s daddr != @%s %s", oif, nftPorts(r.UDP), udpPacketsOut, f.match, f.set, queueOut)
		}
	}
	w("\t}")
	if !r.TCP.Empty() {
		w("")
		w("\tchain prenat {")
		w("\t\ttype filter hook prerouting priority dstnat - 1; policy accept;")
		for _, f := range families {
			if f.on {
				w("\t\t%stcp sport { %s } ct reply packets 1-%d %s saddr != @%s %s", iif, nftPorts(r.TCP), tcpPacketsIn, f.match, f.set, queue)
			}
		}
		w("\t}")
	}
	w("")
	w("\t# What nfqws makes out of an outgoing packet must bypass conntrack:")
	w("\t# fakes with bad seq or timestamps would be marked INVALID and dropped,")
	w("\t# or NATed twice. Anything else it sends stays tracked, so a reset for")
	w("\t# a forwarded client is translated back, except packets conntrack")
	w("\t# cannot follow anyway: fragments and TCP without SYN, RST or ACK.")
	w("\tchain predefrag {")
	w("\t\ttype filter hook output priority -401; policy accept;")
	w("\t\tmeta mark & 0x%08x == 0 return", DesyncMark)
	w("\t\tmeta mark & 0x%08x != 0 counter notrack", PostnatMark)
	w("\t\tip frag-off & 0x1fff != 0 notrack")
	w("\t\texthdr frag exists notrack")
	w("\t\ttcp flags & (syn | rst | ack) == 0 notrack")
	w("\t}")
	w("}")
	return b.String(), nil
}

type family struct {
	on         bool
	match, set string
}

func nftPorts(l portlist.List) string {
	return strings.ReplaceAll(l.String(), ",", ", ")
}

// Apply loads the ruleset, replacing any previous version of the table.
func (r Rules) Apply() error {
	script, err := r.Render()
	if err != nil {
		return err
	}
	return nft(script, "-f", "-")
}

// Remove deletes the table. A missing table is not an error.
func Remove(table string) error {
	err := nft("", "delete", "table", "inet", table)
	if err != nil && strings.Contains(err.Error(), "No such file or directory") {
		return nil
	}
	return err
}

// Exists reports whether the table is loaded.
func Exists(table string) bool {
	return nft("", "list", "table", "inet", table) == nil
}

// List returns the live ruleset of the table.
func List(table string) (string, error) {
	return nftOutput("list", "table", "inet", table)
}

func nft(stdin string, args ...string) error {
	_, err := run(stdin, args...)
	return err
}

func nftOutput(args ...string) (string, error) {
	return run("", args...)
}

func run(stdin string, args ...string) (string, error) {
	// Hard stop: this package must never touch a non-Linux host's network.
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("refusing to run nft on %s", runtime.GOOS)
	}
	cmd := exec.Command("nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), nil
}
