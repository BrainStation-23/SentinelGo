package security

// Evaluation of packet filter rules for one port (#748): who can open a new
// connection to it, given every chain the connection passes. The iptables
// (fwrules_iptables.go) and nftables (fwrules_nft.go) parsers build the
// model. No OS suffix and no exec, so it is tested everywhere.
//
// The evaluator follows sets of source addresses through the chains, one
// arrival interface at a time. It answers for a *new* connection from the
// network, so rules for established traffic don't count as open. Everything
// it isn't sure of is kept apart as "maybe", and a port is only reported
// blocked when no connection may get through.

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

// More rule verdicts, beside those of firewall_rulesparse.go.
const (
	ruleGoto   = "goto"
	ruleNAT    = "nat"    // the destination is rewritten (DNAT, REDIRECT)
	ruleUnsure = "unsure" // decided by something that can't be evaluated
)

// Netfilter hooks a connection to this host, or through it, passes.
const (
	hookIngress    = "ingress"
	hookPrerouting = "prerouting"
	hookInput      = "input"
	hookForward    = "forward"
)

// maxRuleSteps bounds the rules looked at for one connection. Chains that
// jump to each other can multiply; beyond it the result is uncertain.
const maxRuleSteps = 200_000

// fwConn is the connection being evaluated, as the rules see it.
type fwConn struct {
	family   int
	proto    string // "tcp" or "udp"
	port     uint16
	dst      netip.Addr // invalid: any of the host's addresses
	iif, oif string
	dnat     bool // the destination was rewritten
	origPort uint16
	host     *ruleHost
}

// ruleHost is what the evaluator needs to know about the host.
type ruleHost struct {
	locals   []netip.Addr // the host's addresses, loopback excluded
	arrivals []ruleArrival
	// routeOut names the interface that reaches an address, "" if unknown.
	routeOut func(netip.Addr) string
}

// ruleArrival is an interface connections arrive on.
type ruleArrival struct {
	iface string
	// sources limits who is behind the interface (a container bridge only
	// carries its own subnet); nil for anyone.
	sources addrSet
}

// matchResult is how a condition applies to the connections being followed.
type matchResult int

const (
	matchNone   matchResult = iota
	matchAll                // every one of them
	matchSome               // some of them, e.g. those from one source port
	matchUnsure             // can't be told
)

func matchIf(ok bool) matchResult {
	if ok {
		return matchAll
	}
	return matchNone
}

func (m matchResult) not() matchResult {
	switch m {
	case matchNone:
		return matchAll
	case matchAll:
		return matchNone
	}
	return m
}

// fwCond is one condition of a rule other than its source address.
type fwCond func(c *fwConn) matchResult

// evalRule is one rule. src is whom it's for, nil for everyone.
type evalRule struct {
	conds   []fwCond
	src     addrSet
	hasSrc  bool
	verdict string
	target  string // the chain a jump or goto goes to
	nat     natTarget

	// What a NAT rule publishes, for publishedPorts.
	proto string
	ports []portSpan
	dst   addrSet
}

// natTarget is where a NAT rule sends a connection.
type natTarget struct {
	addr   netip.Addr // invalid: this host (REDIRECT)
	port   uint16     // 0: unchanged
	last   uint16     // the end of a port range, else 0
	unsure bool       // one of several, or not understood
	// addrs are the addresses it picks from, when all of them are known.
	addrs []netip.Addr
	// anywhere: where it sends connections isn't known.
	anywhere bool
}

// targets are the addresses connections are sent to; an invalid one is this
// host.
func (t natTarget) targets() []netip.Addr {
	if len(t.addrs) > 0 {
		return t.addrs
	}
	return []netip.Addr{t.addr}
}

// local reports whether connections may be sent to this host itself.
func (t natTarget) local(h *ruleHost) bool {
	return slices.ContainsFunc(t.targets(), func(a netip.Addr) bool { return !a.IsValid() || h.isSelf(a) })
}

func (r *evalRule) when(c fwCond) { r.conds = append(r.conds, c) }

// from limits the rule to sources, on top of any earlier limit.
func (r *evalRule) from(s addrSet) {
	if r.hasSrc {
		s = r.src.intersect(s)
	}
	r.src, r.hasSrc = s, true
}

func (r *evalRule) clone() evalRule {
	out := *r
	out.conds = slices.Clip(r.conds)
	out.ports = slices.Clip(r.ports)
	return out
}

// matches combines the rule's conditions: none if any can't apply, unsure if
// any can't be told.
func (r *evalRule) matches(c *fwConn) matchResult {
	out := matchAll
	for _, cond := range r.conds {
		switch m := cond(c); m {
		case matchNone:
			return matchNone
		default:
			out = max(out, m)
		}
	}
	return out
}

// ruleTable is a table's chains.
type ruleTable struct{ chains map[string][]evalRule }

// baseChain is a chain the kernel calls at a hook.
type baseChain struct {
	table  *ruleTable
	chain  string
	family int // 4, 6, or 0 for both
	hook   string
	prio   int
	nat    bool
	drops  bool   // policy
	dev    string // ingress: the interface it's attached to
	// docker: Docker manages the whole table.
	docker bool
}

func (b *baseChain) covers(family int) bool { return b.family == 0 || b.family == family }

// ruleset is every rule in force on the host.
type ruleset struct {
	bases []baseChain
	// edges are the ports where some rule's answer can change; ports between
	// two of them get the same verdict.
	edges []uint16
	// ifaces are the interface names and patterns the rules mention.
	ifaces []string
}

// finish sorts what the parsers collected.
func (rs *ruleset) finish() {
	for _, family := range []int{4, 6} {
		rs.eachNAT(family, func(r *evalRule, _ bool) {
			if r.nat.port != 0 {
				rs.addEdges([]portSpan{{r.nat.port, max(r.nat.port, r.nat.last)}})
			}
		})
	}
	slices.SortStableFunc(rs.bases, func(a, b baseChain) int { return cmp.Compare(a.prio, b.prio) })
	slices.Sort(rs.edges)
	rs.edges = slices.Compact(rs.edges)
	slices.Sort(rs.ifaces)
	rs.ifaces = slices.Compact(rs.ifaces)
}

// ── conditions ───────────────────────────────────────────────────────────────

// portSpan is an inclusive range of ports.
type portSpan struct{ lo, hi uint16 }

func (rs *ruleset) addEdges(spans []portSpan) {
	for _, s := range spans {
		rs.edges = append(rs.edges, s.lo)
		if s.hi < 65535 {
			rs.edges = append(rs.edges, s.hi+1)
		}
	}
}

func spansContain(spans []portSpan, port uint16) bool {
	return slices.ContainsFunc(spans, func(s portSpan) bool { return port >= s.lo && port <= s.hi })
}

func condUnsure(*fwConn) matchResult { return matchUnsure }
func condSome(*fwConn) matchResult   { return matchSome }
func condNever(*fwConn) matchResult  { return matchNone }

func condNot(c fwCond) fwCond { return func(f *fwConn) matchResult { return c(f).not() } }

// negateIf negates c when neg is set.
func negateIf(neg bool, c fwCond) fwCond {
	if neg {
		return condNot(c)
	}
	return c
}

func condFamily(family int) fwCond {
	return func(c *fwConn) matchResult { return matchIf(c.family == family) }
}

func condProto(protos ...string) fwCond {
	return func(c *fwConn) matchResult { return matchIf(slices.Contains(protos, c.proto)) }
}

func condPort(spans []portSpan) fwCond {
	return func(c *fwConn) matchResult { return matchIf(spansContain(spans, c.port)) }
}

// condOrigPort matches the port the client connected to, before any NAT.
func condOrigPort(spans []portSpan) fwCond {
	return func(c *fwConn) matchResult { return matchIf(spansContain(spans, c.origPort)) }
}

// condDst matches the destination address. A socket on every address is
// reached at each of the host's own, and over UDP at multicast addresses.
func condDst(set addrSet) fwCond {
	return func(c *fwConn) matchResult {
		if c.dst.IsValid() {
			return matchIf(set.contains(c.dst))
		}
		own, in := 0, 0
		for _, a := range c.host.locals {
			if addrFamily(a) != c.family {
				continue
			}
			own++
			if set.contains(a) {
				in++
			}
		}
		multicast := c.proto == "udp" && !set.intersect(multicastAddrs).empty()
		switch {
		case !set.intersect(allAddrs(c.family)).equal(allAddrs(c.family)) && own == 0:
			return matchUnsure
		case in == own:
			return matchAll
		case in > 0 || multicast:
			return matchSome
		}
		return matchNone
	}
}

func (s addrSet) equal(o addrSet) bool { return slices.Equal(s, o) }

func addrFamily(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

// condDstType matches the kind of destination address (addrtype, fib).
func condDstType(types []string) fwCond {
	return func(c *fwConn) matchResult {
		out := matchNone
		for _, t := range types {
			m := c.dstIs(strings.ToLower(t))
			if m == matchAll {
				return matchAll
			}
			out = max(out, m)
		}
		return out
	}
}

// dstIs matches one kind of destination address.
func (c *fwConn) dstIs(kind string) matchResult {
	self := !c.dnat || c.toSelf()
	switch kind {
	case "local":
		return matchIf(self)
	case "unicast":
		return matchIf(!self)
	case "broadcast", "multicast", "anycast":
		if c.proto == "udp" && !c.dnat {
			return matchSome
		}
		return matchNone
	}
	return matchUnsure
}

// toSelf reports whether the connection's known destination is this host.
func (c *fwConn) toSelf() bool { return c.host.isSelf(c.dst) }

func (h *ruleHost) isSelf(a netip.Addr) bool {
	return !a.IsValid() || a.IsLoopback() || slices.Contains(h.locals, a)
}

// condState matches the conntrack state of a new connection. "dnat" is a
// status rather than a state; iptables lists both together.
func condState(states []string) fwCond {
	isNew, dnat := false, false
	for _, s := range states {
		switch strings.ToLower(s) {
		case "new":
			isNew = true
		case "dnat":
			dnat = true
		}
	}
	return func(c *fwConn) matchResult { return matchIf(isNew || (dnat && c.dnat)) }
}

// condIface matches the arrival or, with out, the departure interface.
func condIface(out bool, patterns []string) fwCond {
	return func(c *fwConn) matchResult {
		name := c.iif
		if out {
			name = c.oif
		}
		if name == "" {
			return matchUnsure
		}
		return matchIf(slices.ContainsFunc(patterns, func(p string) bool { return ifaceMatches(p, name) }))
	}
}

// ifaceMatches matches an interface name against a name or a prefix ending
// in "+" (iptables) or "*" (nftables).
func ifaceMatches(pattern, name string) bool {
	if n := len(pattern); n > 0 && (pattern[n-1] == '+' || pattern[n-1] == '*') {
		return strings.HasPrefix(name, pattern[:n-1])
	}
	return pattern == name
}

// condTCPFlags matches the flags of a connection's first packet, a bare SYN.
func condTCPFlags(mask, want []string) fwCond {
	has := func(list []string, flag string) bool {
		return slices.ContainsFunc(list, func(f string) bool { return strings.EqualFold(f, flag) || strings.EqualFold(f, "ALL") })
	}
	syn := has(mask, "SYN") == has(want, "SYN")
	others := slices.ContainsFunc(want, func(f string) bool { return !strings.EqualFold(f, "SYN") && !strings.EqualFold(f, "NONE") })
	return func(c *fwConn) matchResult { return matchIf(c.proto == "tcp" && syn && !others) }
}

// ── following a connection ───────────────────────────────────────────────────

// flow is a set of connections by source: in are those still on their way,
// maybe the ones among them that a rule we can't evaluate may have stopped.
type flow struct{ in, maybe addrSet }

// natHit is a set of connections a NAT rule sent elsewhere.
type natHit struct {
	flow
	target natTarget
	prio   int // of the chain that did it
}

// walker runs connections through one base chain.
type walker struct {
	conn        *fwConn
	table       *ruleTable
	steps       *int
	sure, maybe addrSet // accepted, and possibly accepted
	taint       addrSet // those whose path isn't certain
	nats        []natHit
}

func (w *walker) accept(hit addrSet, m matchResult) {
	if m == matchUnsure {
		w.maybe = w.maybe.union(hit)
		return
	}
	w.sure = w.sure.union(hit.minus(w.taint))
	w.maybe = w.maybe.union(hit.intersect(w.taint))
}

// hits returns the sources in in whose connections a rule applies to, none
// for a rule that decides nothing.
func (r *evalRule) hits(c *fwConn, in addrSet) (matchResult, addrSet) {
	if r.verdict == ruleOther {
		return matchNone, nil
	}
	m := r.matches(c)
	if m == matchNone {
		return m, nil
	}
	if r.hasSrc {
		return m, in.intersect(r.src)
	}
	return m, in
}

// walk runs the connections from in through a chain and returns those that
// leave it undecided, at its end or by a return.
func (w *walker) walk(chain string, in addrSet, depth int) addrSet {
	if depth > maxChainDepth {
		w.taint = w.taint.union(in)
		return in
	}
	var returned addrSet
	rules := w.table.chains[chain]
	for i := range rules {
		if in.empty() {
			break
		}
		if *w.steps++; *w.steps > maxRuleSteps {
			w.taint = w.taint.union(in)
			w.maybe = w.maybe.union(in)
			break
		}
		r := &rules[i]
		m, hit := r.hits(w.conn, in)
		if hit.empty() {
			continue
		}
		stays, leaves := w.apply(r, m, hit, depth)
		returned = returned.union(leaves)
		if m == matchAll && r.verdict != ruleUnsure {
			in = in.minus(hit).union(stays)
		}
	}
	return in.union(returned)
}

// apply carries out a rule's verdict on the connections it matches. stays
// are those that go on to the chain's next rule, leaves those that return
// from the chain.
func (w *walker) apply(r *evalRule, m matchResult, hit addrSet, depth int) (stays, leaves addrSet) {
	if m == matchUnsure && r.verdict != ruleAccept {
		w.taint = w.taint.union(hit)
	}
	switch r.verdict {
	case ruleAccept:
		w.accept(hit, m)
	case ruleReturn:
		return nil, hit
	case ruleJump:
		return w.walk(r.target, hit, depth+1), nil
	case ruleGoto:
		return nil, w.walk(r.target, hit, depth+1)
	case ruleNAT:
		if r.nat.unsure {
			w.taint = w.taint.union(hit)
		}
		w.nats = append(w.nats, natHit{flow: flow{hit, hit.intersect(w.taint)}, target: r.nat})
	case ruleUnsure:
		w.taint = w.taint.union(hit)
		w.accept(hit, matchUnsure)
	}
	return nil, nil
}

// pass runs a flow through every chain at a hook: a connection must be let
// through by each of them. NAT hits leave the flow.
func (rs *ruleset) pass(hook string, c *fwConn, f flow, steps *int) (flow, []natHit) {
	var nats []natHit
	for i := range rs.bases {
		if b := &rs.bases[i]; b.hook == hook {
			var hits []natHit
			f, hits = b.pass(c, f, steps)
			nats = append(nats, hits...)
		}
	}
	return f, nats
}

// afterNAT runs the connections a NAT rule rewrote through the prerouting
// chains that come after it. A later NAT chain leaves them as they are. The
// order of chains with the same priority isn't known, so those don't count.
func (rs *ruleset) afterNAT(c *fwConn, n natHit, steps *int) flow {
	f := n.flow
	for i := range rs.bases {
		if b := &rs.bases[i]; b.hook == hookPrerouting && !b.nat && b.prio > n.prio {
			f, _ = b.pass(c, f, steps)
		}
	}
	return f
}

// pass runs a flow through one base chain.
func (b *baseChain) pass(c *fwConn, f flow, steps *int) (flow, []natHit) {
	if f.in.empty() || !b.covers(c.family) || (b.dev != "" && b.dev != c.iif) {
		return f, nil
	}
	w := walker{conn: c, table: b.table, steps: steps, taint: f.maybe}
	rest := w.walk(b.chain, f.in, 0)
	if !b.drops {
		w.accept(rest, matchAll)
	}
	for i := range w.nats {
		w.nats[i].prio = b.prio
	}
	return flow{in: w.sure.union(w.maybe), maybe: w.maybe.minus(w.sure)}, w.nats
}

// reach is who can reach a port: on this host, and wherever NAT rules send
// its connections.
type reach struct {
	local     flow
	forwarded flow
	// redirected: some connections to the port are sent to another host or
	// container; direct: some still come to this host.
	redirected, direct bool
}

func (f flow) join(o flow) flow {
	sure := f.in.minus(f.maybe).union(o.in.minus(o.maybe))
	in := f.in.union(o.in)
	return flow{in: in, maybe: in.minus(sure)}
}

// reachFrom follows connections to c's port that arrive on one interface.
// With only set, connections that reach this host on another port than only
// are left out.
func (rs *ruleset) reachFrom(c fwConn, a ruleArrival, only uint16) reach {
	in := allAddrs(c.family).minus(loopbackAddrs)
	if a.sources != nil {
		in = in.intersect(a.sources)
	}
	c.iif, c.origPort = a.iface, c.port
	steps := 0
	f, nats := rs.pass(hookIngress, &c, flow{in: in}, &steps)
	f, more := rs.pass(hookPrerouting, &c, f, &steps)
	var out reach
	for _, n := range append(nats, more...) {
		rs.follow(&out, c, n, only, &steps)
	}
	if only == 0 && !f.in.empty() {
		out.direct = true
		got, _ := rs.pass(hookInput, &c, f, &steps)
		out.local = out.local.join(got)
	}
	return out
}

// follow adds where a NAT rule sends connections to c's port.
func (rs *ruleset) follow(out *reach, c fwConn, n natHit, only uint16, steps *int) {
	c.dnat = true
	if n.target.port != 0 {
		c.port = n.target.port
	}
	for _, addr := range n.target.targets() {
		to := c
		if addr.IsValid() {
			to.dst = addr
		}
		f := rs.afterNAT(&to, n, steps)
		if c.host.isSelf(addr) {
			if only == 0 || to.port == only {
				got, _ := rs.pass(hookInput, &to, f, steps)
				out.local = out.local.join(got)
			}
			continue
		}
		out.redirected = true
		to.oif = c.host.routeOut(addr)
		got, _ := rs.pass(hookForward, &to, f, steps)
		out.forwarded = out.forwarded.join(got)
	}
	if n.target.anywhere {
		out.redirected = true
		out.forwarded = out.forwarded.join(flow{in: n.in, maybe: n.in})
	}
}

// reachPort works out who can connect to a port, over every interface.
func (rs *ruleset) reachPort(c fwConn) reach {
	var out reach
	add := func(r reach) {
		out.local = out.local.join(r.local)
		out.forwarded = out.forwarded.join(r.forwarded)
		out.redirected = out.redirected || r.redirected
		out.direct = out.direct || r.direct
	}
	arrivals := rs.distinctArrivals(c.host.arrivals)
	for _, a := range arrivals {
		add(rs.reachFrom(c, a, 0))
	}
	// Another port may be redirected to this one.
	for _, from := range rs.redirectsTo(c) {
		other := c
		other.port = from
		for _, a := range arrivals {
			add(reach{local: rs.reachFrom(other, a, c.port).local})
		}
	}
	if rs.mayRedirectTo(c) {
		to := c
		to.dnat = true
		for _, a := range arrivals {
			to.iif = a.iface
			in := allAddrs(c.family).minus(loopbackAddrs)
			if a.sources != nil {
				in = in.intersect(a.sources)
			}
			steps := 0
			got, _ := rs.pass(hookInput, &to, flow{in: in, maybe: in}, &steps)
			out.local = out.local.join(got)
		}
	}
	return out
}

// mayRedirectTo reports whether a NAT rule may send connections for another
// port to c's port on this host without redirectsTo being able to tell which:
// the rule picks from several targets, or doesn't say which ports it's for.
func (rs *ruleset) mayRedirectTo(c fwConn) bool {
	may := false
	rs.eachNAT(c.family, func(r *evalRule, _ bool) {
		if (r.proto != "" && r.proto != c.proto) || !r.nat.local(c.host) {
			return
		}
		switch {
		case r.nat.port == 0:
			may = may || (r.nat.unsure && r.nat.anywhere)
		case r.nat.last != 0:
			may = may || (c.port >= r.nat.port && c.port <= r.nat.last)
		case r.nat.port == c.port:
			may = may || len(r.ports) == 0
		}
	})
	return may
}

// distinctArrivals keeps one of the interfaces that no rule tells apart.
// With no interface known or up, every name the rules mention stands for
// itself, plus one they don't mention.
func (rs *ruleset) distinctArrivals(arrivals []ruleArrival) []ruleArrival {
	if len(arrivals) == 0 {
		return rs.namedArrivals()
	}
	var out []ruleArrival
	seen := map[string]bool{}
	for _, a := range arrivals {
		if a.sources != nil {
			out = append(out, a)
			continue
		}
		key := rs.ifaceKey(a.iface)
		if !seen[key] {
			seen[key] = true
			out = append(out, a)
		}
	}
	return out
}

// namedArrivals stands in for interfaces that aren't known.
func (rs *ruleset) namedArrivals() []ruleArrival {
	var out []ruleArrival
	for _, p := range rs.ifaces {
		if name := strings.TrimRight(p, "+*"); name != "" && name != "lo" {
			out = append(out, ruleArrival{iface: name})
		}
	}
	return append(out, ruleArrival{iface: "(other)"})
}

// ifaceKey says which of the rules' interface patterns a name matches.
func (rs *ruleset) ifaceKey(name string) string {
	key := make([]byte, len(rs.ifaces))
	for i, p := range rs.ifaces {
		key[i] = '0'
		if ifaceMatches(p, name) {
			key[i] = '1'
		}
	}
	return string(key)
}

// eachNAT calls fn for the NAT rules connections to the host can meet, with
// whether Docker manages the rule.
func (rs *ruleset) eachNAT(family int, fn func(r *evalRule, docker bool)) {
	for i := range rs.bases {
		b := &rs.bases[i]
		if b.hook != hookPrerouting || !b.covers(family) {
			continue
		}
		seen := map[string]bool{}
		var visit func(chain string, docker bool)
		visit = func(chain string, docker bool) {
			if seen[chain] {
				return
			}
			seen[chain] = true
			rules := b.table.chains[chain]
			for j := range rules {
				switch r := &rules[j]; r.verdict {
				case ruleNAT:
					fn(r, docker)
				case ruleJump, ruleGoto:
					visit(r.target, docker || isDockerChain(r.target))
				}
			}
		}
		visit(b.chain, b.docker)
	}
}

// redirectsTo lists the other ports whose connections a NAT rule may send to
// c's port on this host, one per rule and port range.
func (rs *ruleset) redirectsTo(c fwConn) []uint16 {
	var out []uint16
	rs.eachNAT(c.family, func(r *evalRule, _ bool) {
		if r.nat.port != c.port || (r.nat.addr.IsValid() && !c.host.isSelf(r.nat.addr)) || (r.proto != "" && r.proto != c.proto) {
			return
		}
		for _, s := range r.ports {
			if s.lo != c.port && !slices.Contains(out, s.lo) {
				out = append(out, s.lo)
			}
		}
	})
	return out
}

// filtersInput reports whether any rule at the input hook, or a chain policy
// there, can stop a connection of the family. When none can, the host has no
// firewall as far as that family goes.
func (rs *ruleset) filtersInput(family int) bool {
	for i := range rs.bases {
		b := &rs.bases[i]
		early := b.hook == hookIngress || b.hook == hookPrerouting
		if !b.covers(family) || (b.hook != hookInput && !early) {
			continue
		}
		if b.drops || b.table.canDrop(b.chain, early, map[string]bool{}) {
			return true
		}
	}
	return false
}

// canDrop reports whether a chain has a rule that stops connections. Docker's
// chains are about its containers; so are early rules for other addresses.
func (t *ruleTable) canDrop(chain string, early bool, seen map[string]bool) bool {
	if seen[chain] || isDockerChain(chain) {
		return false
	}
	seen[chain] = true
	return slices.ContainsFunc(t.chains[chain], func(r evalRule) bool {
		switch r.verdict {
		case ruleDrop, ruleUnsure:
			return !early || r.dst == nil
		case ruleJump, ruleGoto:
			return t.canDrop(r.target, early, seen)
		}
		return false
	})
}

// ── published ports ──────────────────────────────────────────────────────────

// publishedPort is a host port that NAT rules send to a container.
type publishedPort struct {
	proto  string
	port   uint16
	addr   netip.Addr // the host address it's published on; unspecified for all
	docker bool
}

// maxPublishedRange bounds the ports listed for one rule with a port range.
const maxPublishedRange = 256

// publishedPorts lists the ports sent to another address on or behind this
// host, in the order of the rules.
func (rs *ruleset) publishedPorts(host *ruleHost) []publishedPort {
	var out []publishedPort
	seen := map[publishedPort]bool{}
	for _, family := range []int{4, 6} {
		rs.eachNAT(family, func(r *evalRule, docker bool) {
			if r.proto == "" || addrFamily(r.nat.addr) != family || !r.nat.addr.IsValid() || host.isSelf(r.nat.addr) {
				return
			}
			for _, port := range spanPorts(r.ports) {
				p := publishedPort{proto: r.proto, port: port, addr: publishedOn(r.dst, family), docker: docker}
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		})
	}
	return out
}

// spanPorts lists the ports in spans, at most maxPublishedRange of each.
func spanPorts(spans []portSpan) []uint16 {
	var out []uint16
	for _, s := range spans {
		for n := 0; n < maxPublishedRange && int(s.lo)+n <= int(s.hi); n++ {
			out = append(out, s.lo+uint16(n)) // #nosec G115 -- n is below maxPublishedRange
		}
	}
	return out
}

// publishedOn is the host address a NAT rule is for: the one it names, or
// every address.
func publishedOn(dst addrSet, family int) netip.Addr {
	if len(dst) == 1 && dst[0].lo == dst[0].hi {
		return dst[0].lo
	}
	return allAddrs(family)[0].lo
}

// ── verdicts ─────────────────────────────────────────────────────────────────

// Why a verdict is "unknown" (reason in the payload).
const (
	reasonUnsupportedRule = "unsupported_rule"
	reasonUnreadable      = "rules_unreadable"
	reasonPerAppFirewall  = "per_app_firewall"
	reasonThirdParty      = "third_party_firewall"
)

func unknownResult(reason string) firewallResult {
	return firewallResult{verdict: firewallUnknown, reason: reason}
}

// result turns who gets through into a verdict. Connections that may get
// through make it unknown, unless everyone certainly does anyway.
func (f flow) result(family int) firewallResult {
	scope := f.in.minus(f.maybe).scope(family)
	switch {
	case scope.kind == remoteAny || (scope.kind != "" && f.maybe.empty()):
		return firewallResult{verdict: firewallAllowed, scope: scope}
	case !f.maybe.empty():
		return unknownResult(reasonUnsupportedRule)
	}
	return firewallResult{verdict: firewallBlocked}
}
