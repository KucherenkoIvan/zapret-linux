// Package portlist parses and normalizes the port filter syntax shared by
// winws, nfqws and Flowseal's game filter: comma-separated ports and
// inclusive ranges, e.g. "80,443,50000-50100".
package portlist

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Range is an inclusive port range. A single port has Lo == Hi.
type Range struct {
	Lo, Hi uint16
}

// List is a sorted set of non-overlapping, non-adjacent ranges. The zero
// value is the empty list.
type List []Range

// Parse reads a comma-separated list of ports and ranges. Whitespace around
// items is ignored; empty items and port 0 are errors.
func Parse(s string) (List, error) {
	var l List
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, fmt.Errorf("empty item in port list %q", s)
		}
		r, err := parseRange(item)
		if err != nil {
			return nil, err
		}
		l = append(l, r)
	}
	return l.normalize(), nil
}

func parseRange(item string) (Range, error) {
	loStr, hiStr, isRange := strings.Cut(item, "-")
	lo, err := parsePort(loStr)
	if err != nil {
		return Range{}, err
	}
	if !isRange {
		return Range{lo, lo}, nil
	}
	hi, err := parsePort(hiStr)
	if err != nil {
		return Range{}, err
	}
	if lo > hi {
		return Range{}, fmt.Errorf("port range %q is reversed", item)
	}
	return Range{lo, hi}, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}

// Union returns the merged set of both lists.
func (l List) Union(other List) List {
	return append(slices.Clone(l), other...).normalize()
}

// Empty reports whether the list matches no port.
func (l List) Empty() bool { return len(l) == 0 }

// String renders the list in winws/nfqws syntax.
func (l List) String() string {
	parts := make([]string, len(l))
	for i, r := range l {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}

func (r Range) String() string {
	if r.Lo == r.Hi {
		return strconv.Itoa(int(r.Lo))
	}
	return fmt.Sprintf("%d-%d", r.Lo, r.Hi)
}

// normalize sorts and merges overlapping or adjacent ranges. nftables rejects
// overlapping elements in an interval set, and Flowseal's lists do overlap
// once the game filter (1024-65535) joins 2053, 8443 and friends.
func (l List) normalize() List {
	if len(l) == 0 {
		return nil
	}
	l = slices.Clone(l)
	slices.SortFunc(l, func(a, b Range) int { return int(a.Lo) - int(b.Lo) })
	out := List{l[0]}
	for _, r := range l[1:] {
		last := &out[len(out)-1]
		if uint32(r.Lo) <= uint32(last.Hi)+1 {
			last.Hi = max(last.Hi, r.Hi)
			continue
		}
		out = append(out, r)
	}
	return out
}
