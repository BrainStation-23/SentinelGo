package security

// Sets of source addresses, for working out whom a packet filter's rules let
// in (#748). No OS suffix so they are tested everywhere.

import (
	"math"
	"net/netip"
	"slices"
)

// addrRange is an inclusive range of addresses of one family.
type addrRange struct{ lo, hi netip.Addr }

// addrSet is a set of addresses: sorted, disjoint ranges, IPv4 before IPv6.
// The operations return new sets and never change their operands.
type addrSet []addrRange

var (
	allIPv4 = addrSet{prefixRange(netip.MustParsePrefix("0.0.0.0/0"))} // NOSONAR every IPv4 address
	allIPv6 = addrSet{prefixRange(netip.MustParsePrefix("::/0"))}      // NOSONAR every IPv6 address

	loopbackAddrs = newAddrSet(
		prefixRange(netip.MustParsePrefix("127.0.0.0/8")), // NOSONAR loopback
		prefixRange(netip.MustParsePrefix("::1/128")),     // NOSONAR loopback
	)
	multicastAddrs = newAddrSet(
		prefixRange(netip.MustParsePrefix("224.0.0.0/4")),        // NOSONAR multicast
		prefixRange(netip.MustParsePrefix("255.255.255.255/32")), // NOSONAR broadcast
		prefixRange(netip.MustParsePrefix("ff00::/8")),           // NOSONAR multicast
	)
)

// allAddrs is every address of a family (4 or 6).
func allAddrs(family int) addrSet {
	if family == 4 {
		return allIPv4
	}
	return allIPv6
}

// prefixRange is the range a prefix covers.
func prefixRange(p netip.Prefix) addrRange {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	hi, _ := netip.AddrFromSlice(b)
	return addrRange{p.Addr(), hi}
}

// newAddrSet builds a set from ranges in any order. Ranges that mix families
// or run backwards are dropped.
func newAddrSet(ranges ...addrRange) addrSet {
	rs := make([]addrRange, 0, len(ranges))
	for _, r := range ranges {
		if r.lo.IsValid() && r.lo.BitLen() == r.hi.BitLen() && r.lo.Compare(r.hi) <= 0 {
			rs = append(rs, r)
		}
	}
	slices.SortFunc(rs, func(a, b addrRange) int { return a.lo.Compare(b.lo) })
	var out addrSet
	for _, r := range rs {
		if n := len(out); n > 0 && out[n-1].touches(r) {
			if r.hi.Compare(out[n-1].hi) > 0 {
				out[n-1].hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// touches reports whether o, which doesn't start before r, overlaps r or
// follows it without a gap.
func (r addrRange) touches(o addrRange) bool {
	if r.hi.BitLen() != o.lo.BitLen() {
		return false
	}
	return o.lo.Compare(r.hi) <= 0 || r.hi.Next() == o.lo
}

func (s addrSet) empty() bool { return len(s) == 0 }

func (s addrSet) contains(a netip.Addr) bool {
	_, ok := slices.BinarySearchFunc(s, a, func(r addrRange, a netip.Addr) int {
		switch {
		case r.hi.Compare(a) < 0:
			return -1
		case r.lo.Compare(a) > 0:
			return 1
		}
		return 0
	})
	return ok
}

func (s addrSet) union(o addrSet) addrSet {
	switch {
	case len(s) == 0:
		return o
	case len(o) == 0:
		return s
	}
	return newAddrSet(slices.Concat(s, o)...)
}

func (s addrSet) intersect(o addrSet) addrSet {
	var out addrSet
	for i, j := 0, 0; i < len(s) && j < len(o); {
		lo, hi := s[i].lo, s[i].hi
		if o[j].lo.Compare(lo) > 0 {
			lo = o[j].lo
		}
		if o[j].hi.Compare(hi) < 0 {
			hi = o[j].hi
		}
		if lo.Compare(hi) <= 0 {
			out = append(out, addrRange{lo, hi})
		}
		if s[i].hi.Compare(o[j].hi) < 0 {
			i++
		} else {
			j++
		}
	}
	return out
}

// minus returns the addresses of s that aren't in o.
func (s addrSet) minus(o addrSet) addrSet {
	if len(o) == 0 {
		return s
	}
	var out addrSet
	j := 0
	for _, r := range s {
		for j < len(o) && o[j].hi.Compare(r.lo) < 0 {
			j++
		}
		out = append(out, r.without(o[j:])...)
	}
	return out
}

// without returns what is left of r outside the ranges of o.
func (r addrRange) without(o addrSet) addrSet {
	var out addrSet
	for _, cut := range o {
		if cut.lo.Compare(r.hi) > 0 {
			break
		}
		if cut.lo.Compare(r.lo) > 0 {
			out = append(out, addrRange{r.lo, cut.lo.Prev()})
		}
		if cut.hi.Compare(r.hi) >= 0 {
			return out
		}
		r.lo = cut.hi.Next()
	}
	return append(out, r)
}

// share is the part of a family's address space the set covers, 0 to 1.
func (s addrSet) share(family int) float64 {
	total := 0.0
	for _, r := range s.intersect(allAddrs(family)) {
		total += position(r.hi) - position(r.lo)
	}
	return total
}

// position is where an address lies in its family's space, 0 to 1. Only the
// top 64 bits of an IPv6 address count.
func position(a netip.Addr) float64 {
	b := a.AsSlice()
	v := 0.0
	for i := 0; i < min(len(b), 8); i++ {
		v += float64(b[i]) * math.Pow(2, float64(-8*(i+1)))
	}
	return v
}

// String formats a range as an address, a prefix or "first-last".
func (r addrRange) String() string {
	if r.lo == r.hi {
		return r.lo.String()
	}
	for bits := 0; bits < r.lo.BitLen(); bits++ {
		p, err := r.lo.Prefix(bits)
		if err == nil && p.Addr() == r.lo && prefixRange(p).hi == r.hi {
			return p.String()
		}
	}
	return r.lo.String() + "-" + r.hi.String()
}

// anyShare is how much of the address space counts as "any address". An
// allow rule for everyone behind a few block rules, or for the whole IPv6
// internet (2000::/3), still lets in anyone who cares to connect.
const anyShare = 0.124

// scope describes whom a set of allowed sources lets in.
func (s addrSet) scope(family int) remoteScope {
	var out remoteScope
	s = s.intersect(allAddrs(family))
	switch {
	case s.empty():
	case s.share(family) >= anyShare:
		out.widen(remoteAny)
	default:
		for _, r := range s[:min(len(s), maxRemoteAddresses)] {
			out.widen(remoteSpecific, r.String())
		}
	}
	return out
}

// parseAddrRange parses an address, a prefix ("10.0.0.0/8",
// "10.0.0.0/255.0.0.0") or a range ("10.0.0.1-10.0.0.9").
func parseAddrRange(s string) (addrRange, bool) {
	if p, ok := parseAddressOrPrefix(s); ok {
		return prefixRange(p), true
	}
	if lo, hi, ok := cutAddrs(s, '-'); ok && lo.BitLen() == hi.BitLen() && lo.Compare(hi) <= 0 {
		return addrRange{lo, hi}, true
	}
	if ip, mask, ok := cutAddrs(s, '/'); ok && ip.Is4() && mask.Is4() {
		if bits, ok := maskBits(mask); ok {
			return prefixRange(netip.PrefixFrom(ip, bits)), true
		}
	}
	return addrRange{}, false
}

// cutAddrs parses two addresses separated by sep.
func cutAddrs(s string, sep byte) (a, b netip.Addr, ok bool) {
	i := slices.Index([]byte(s), sep)
	if i < 0 {
		return a, b, false
	}
	a, err1 := netip.ParseAddr(s[:i])
	b, err2 := netip.ParseAddr(s[i+1:])
	return a.Unmap(), b.Unmap(), err1 == nil && err2 == nil
}

// maskBits is the prefix length of an IPv4 netmask; ok is false for a mask
// with gaps.
func maskBits(mask netip.Addr) (bits int, ok bool) {
	ones, ended := 0, false
	for _, b := range mask.AsSlice() {
		for i := 7; i >= 0; i-- {
			set := b&(1<<i) != 0
			if set && ended {
				return 0, false
			}
			if set {
				ones++
			} else {
				ended = true
			}
		}
	}
	return ones, true
}
