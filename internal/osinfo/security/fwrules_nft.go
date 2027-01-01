package security

// `nft -j list ruleset` into the rule model of fwrules.go (#747).

import (
	"encoding/json"
	"math"
	"net/netip"
	"slices"
	"strings"
)

// maxNftExpansion bounds the rules one nftables rule with a verdict map or a
// set of concatenated keys turns into.
const maxNftExpansion = 4096

// nftObject is one entry of the listing; only one field is set.
type nftObject struct {
	Chain *nftChainObj `json:"chain"`
	Rule  *nftRuleObj  `json:"rule"`
	Set   *nftSetObj   `json:"set"`
	Map   *nftSetObj   `json:"map"`
}

type nftChainObj struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Prio   int    `json:"prio"`
	Policy string `json:"policy"`
	Dev    any    `json:"dev"` // a name, or several
}

type nftRuleObj struct {
	Family string           `json:"family"`
	Table  string           `json:"table"`
	Chain  string           `json:"chain"`
	Expr   []map[string]any `json:"expr"`
}

type nftSetObj struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Elem   []any  `json:"elem"`
}

// nftParser adds an nftables listing to a ruleset.
type nftParser struct {
	rs     *ruleset
	skip   func(family, table string) bool
	tables map[string]*ruleTable // by "family table"
	sets   map[string][]any      // by "family table name"
}

// addNft parses `nft -j list ruleset` into rs. Tables that skip names are
// left out: those iptables-save already gave. ok is false when the output
// isn't a listing.
func (rs *ruleset) addNft(out string, skip func(family, table string) bool) (ok bool) {
	var listing struct {
		Objects []nftObject `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &listing) != nil || listing.Objects == nil {
		return false
	}
	p := nftParser{rs: rs, skip: skip, tables: map[string]*ruleTable{}, sets: map[string][]any{}}
	for _, o := range listing.Objects {
		switch {
		case o.Chain != nil:
			p.chain(o.Chain)
		case o.Set != nil:
			p.sets[o.Set.key()] = o.Set.Elem
		case o.Map != nil:
			p.sets[o.Map.key()] = o.Map.Elem
		}
	}
	for _, o := range listing.Objects {
		if o.Rule != nil {
			p.rule(o.Rule)
		}
	}
	return true
}

func (s *nftSetObj) key() string { return s.Family + " " + s.Table + " " + s.Name }

// nftFamily maps a table's family to an address family, 0 for both. ok is
// false for families connections to the host's ports don't pass.
func nftFamily(family string) (n int, ok bool) {
	switch family {
	case "ip":
		return 4, true
	case "ip6":
		return 6, true
	case "inet", "netdev":
		return 0, true
	}
	return 0, false
}

// table returns the table, nil when it's left out.
func (p *nftParser) table(family, name string) *ruleTable {
	if _, ok := nftFamily(family); !ok || p.skip(family, name) {
		return nil
	}
	key := family + " " + name
	if p.tables[key] == nil {
		p.tables[key] = &ruleTable{chains: map[string][]evalRule{}}
	}
	return p.tables[key]
}

func (p *nftParser) chain(c *nftChainObj) {
	t := p.table(c.Family, c.Table)
	if t == nil {
		return
	}
	t.chains[c.Name] = nil
	switch c.Hook {
	case hookIngress, hookPrerouting, hookInput, hookForward:
	default:
		return
	}
	family, _ := nftFamily(c.Family)
	base := baseChain{
		table: t, chain: c.Name, family: family, hook: c.Hook, prio: c.Prio, nat: c.Type == "nat",
		drops: c.Policy == "drop", docker: isDockerChain(c.Table),
	}
	devs := nftStrings(c.Dev)
	if c.Hook != hookIngress || len(devs) == 0 {
		p.rs.bases = append(p.rs.bases, base)
		return
	}
	for _, d := range devs {
		base.dev = d
		p.rs.ifaces = append(p.rs.ifaces, d)
		p.rs.bases = append(p.rs.bases, base)
	}
}

func (p *nftParser) rule(r *nftRuleObj) {
	t := p.table(r.Family, r.Table)
	if t == nil {
		return
	}
	b := nftRule{parser: p, scope: r.Family + " " + r.Table + " ", open: []evalRule{{}}}
	for _, stmt := range r.Expr {
		for name, arg := range stmt {
			if !b.done {
				b.statement(name, arg)
			}
		}
	}
	t.chains[r.Chain] = append(t.chains[r.Chain], b.out...)
}

// nftRule translates one rule. open are the variants still waiting for a
// verdict: a set of concatenated keys makes one variant per element.
type nftRule struct {
	parser *nftParser
	scope  string // "family table ", to look sets up
	open   []evalRule
	out    []evalRule
	done   bool
}

// nftNeutralStatements don't decide what happens to a packet.
var nftNeutralStatements = map[string]bool{
	"counter": true, "log": true, "mangle": true, "notrack": true, "set": true, "map": true, "ct helper": true,
	"ct timeout": true, "ct expectation": true, "flow": true, "secmark": true, "dup": true, "last": true,
	"masquerade": true, "snat": true, "continue": true, "meter": true, "comment": true,
}

func (b *nftRule) statement(name string, arg any) {
	switch name {
	case "match":
		b.match(asMap(arg))
	case "vmap":
		b.vmap(asMap(arg))
	case "accept", "drop", "reject", "return", "jump", "goto":
		b.finish(nftVerdictRule(name, arg))
	case "dnat", "redirect":
		b.finish(evalRule{verdict: ruleNAT, nat: nftNatTarget(asMap(arg))})
	case "xt":
		b.xt(asMap(arg))
	default:
		if nftNeutralStatements[name] {
			return
		}
		if name == "limit" || name == "quota" || name == "ct count" {
			b.when(condUnsure)
			return
		}
		b.finish(evalRule{verdict: ruleUnsure})
	}
}

// xt is an iptables extension nft can't show. iptables-save shows it, so
// this matters only where that couldn't be read.
func (b *nftRule) xt(arg map[string]any) {
	name, _ := arg["name"].(string)
	switch {
	case arg["type"] == "target" && neutralTargets[name]:
	case arg["type"] == "match":
		b.when(condUnsure)
	default:
		b.finish(evalRule{verdict: ruleUnsure})
	}
}

// nftVerdictRule is the verdict part of a rule.
func nftVerdictRule(name string, arg any) evalRule {
	switch name {
	case "accept":
		return evalRule{verdict: ruleAccept}
	case "drop", "reject":
		return evalRule{verdict: ruleDrop}
	case "return":
		return evalRule{verdict: ruleReturn}
	case "jump", "goto":
		target, _ := asMap(arg)["target"].(string)
		return evalRule{verdict: name, target: target}
	case "continue":
		return evalRule{verdict: ruleOther}
	}
	return evalRule{verdict: ruleUnsure}
}

// finish gives the open variants their verdict.
func (b *nftRule) finish(v evalRule) {
	for _, r := range b.open {
		r.verdict, r.target, r.nat = v.verdict, v.target, v.nat
		b.out = append(b.out, r)
	}
	b.open, b.done = nil, true
}

func (b *nftRule) when(c fwCond) {
	for i := range b.open {
		b.open[i].when(c)
	}
}

// match handles {"op": "==", "left": key, "right": value}.
func (b *nftRule) match(m map[string]any) {
	op, _ := m["op"].(string)
	values, ok := b.values(m["right"])
	if !ok {
		b.when(condUnsure)
		return
	}
	parts := nftKeyParts(m["left"])
	if len(parts) > 1 {
		if op != "==" && op != "in" {
			b.when(condUnsure)
			return
		}
		b.expand(values, func(r *evalRule, v any) { b.concat(r, parts, v) })
		return
	}
	for i := range b.open {
		b.key(&b.open[i], parts[0], op, values)
	}
}

// vmap handles {"key": key, "data": verdict map}: one rule per element. The
// elements don't overlap, so their order doesn't matter.
func (b *nftRule) vmap(m map[string]any) {
	elems, ok := b.values(m["data"])
	if !ok {
		b.finish(evalRule{verdict: ruleUnsure})
		return
	}
	parts := nftKeyParts(m["key"])
	rest := b.open
	b.expand(elems, func(r *evalRule, v any) {
		pair, _ := v.([]any)
		if len(pair) != 2 {
			r.verdict = ruleUnsure
			return
		}
		for name, arg := range asMap(pair[1]) {
			v := nftVerdictRule(name, arg)
			r.verdict, r.target = v.verdict, v.target
		}
		b.concat(r, parts, pair[0])
	})
	b.out = append(b.out, b.open...)
	b.open = rest
}

// expand replaces every open variant with one per value.
func (b *nftRule) expand(values []any, apply func(r *evalRule, v any)) {
	if len(values)*len(b.open) > maxNftExpansion {
		for i := range b.open {
			b.open[i].when(condUnsure)
			b.open[i].verdict = ruleUnsure
		}
		return
	}
	out := make([]evalRule, 0, len(values)*len(b.open))
	for i := range b.open {
		for _, v := range values {
			r := b.open[i].clone()
			apply(&r, v)
			out = append(out, r)
		}
	}
	b.open = out
}

// concat applies an element's parts to the keys they belong to.
func (b *nftRule) concat(r *evalRule, parts []any, v any) {
	values := []any{v}
	if len(parts) > 1 {
		c, _ := nftElem(v).(map[string]any)
		values, _ = c["concat"].([]any)
		if len(values) != len(parts) {
			r.when(condUnsure)
			return
		}
	}
	for i, part := range parts {
		flat, ok := b.values(values[i])
		if !ok {
			r.when(condUnsure)
			continue
		}
		b.key(r, part, "==", flat)
	}
}

// nftKeyParts splits a concatenated key.
func nftKeyParts(left any) []any {
	if parts, ok := asMap(left)["concat"].([]any); ok && len(parts) > 0 {
		return parts
	}
	return []any{left}
}

// values flattens a match's right side into its elements. ok is false for a
// named set that isn't in the listing.
func (b *nftRule) values(v any) ([]any, bool) {
	switch v := v.(type) {
	case string:
		if name, isSet := strings.CutPrefix(v, "@"); isSet {
			elems, ok := b.parser.sets[b.scope+name]
			return nftElems(elems), ok
		}
	case []any:
		return nftElems(v), true
	case map[string]any:
		if set, ok := v["set"].([]any); ok {
			return nftElems(set), true
		}
	}
	return []any{nftElem(v)}, true
}

func nftElems(in []any) []any {
	out := make([]any, 0, len(in))
	for _, v := range in {
		out = append(out, nftElem(v))
	}
	return out
}

// nftElem unwraps {"elem": {"val": x, "timeout": …}}.
func nftElem(v any) any {
	if e, ok := asMap(v)["elem"].(map[string]any); ok {
		return e["val"]
	}
	return v
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func nftStrings(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// ── keys ─────────────────────────────────────────────────────────────────────

// key adds the condition "left op values" to r.
func (b *nftRule) key(r *evalRule, left any, op string, values []any) {
	neg := op == "!="
	known := neg || op == "==" || op == "in" || op == ""
	l := asMap(left)
	switch {
	case l["payload"] != nil:
		b.payload(r, asMap(l["payload"]), op, values)
	case !known:
		r.when(condUnsure)
	case l["meta"] != nil:
		b.meta(r, asMap(l["meta"]), neg, values)
	case l["ct"] != nil:
		b.ct(r, asMap(l["ct"]), neg, values)
	case l["fib"] != nil:
		r.when(nftFib(asMap(l["fib"]), neg, values))
	case l["&"] != nil:
		r.when(nftMasked(l["&"], neg, values))
	default:
		r.when(condUnsure)
	}
}

func (b *nftRule) payload(r *evalRule, f map[string]any, op string, values []any) {
	proto, _ := f["protocol"].(string)
	field, _ := f["field"].(string)
	neg := op == "!="
	switch proto {
	case "tcp", "udp", "th":
		b.transport(r, proto, field, op, values)
	case "ip", "ip6":
		family := 4
		if proto == "ip6" {
			family = 6
		}
		r.when(condFamily(family))
		if op != "==" && op != "in" && op != "" && !neg {
			r.when(condUnsure)
			return
		}
		b.network(r, family, field, neg, values)
	case "icmp", "icmpv6", "igmp", "esp", "ah", "sctp", "dccp", "udplite", "arp", "comp":
		r.when(condNever)
	default: // Ethernet addresses, raw payload
		r.when(condUnsure)
	}
}

// transport handles TCP and UDP header fields.
func (b *nftRule) transport(r *evalRule, proto, field, op string, values []any) {
	if proto != "th" {
		r.proto = proto
		r.when(condProto(proto))
	}
	switch field {
	case "sport":
		r.when(condSome)
	case "dport":
		spans, ok := nftSpans(op, values)
		if !ok {
			r.when(condUnsure)
			return
		}
		b.parser.rs.addEdges(spans)
		if op != "!=" {
			r.ports = spans
		}
		r.when(negateIf(op == "!=", condPort(spans)))
	case "flags":
		r.when(negateIf(op == "!=", nftFlags(op, values)))
	default:
		r.when(condUnsure)
	}
}

// nftFlags matches "tcp flags syn" (the flag is set) and "== syn" (and no
// other is).
func nftFlags(op string, values []any) fwCond {
	flags := nftStrings(values)
	if len(flags) == 0 {
		return condUnsure
	}
	if op == "==" || op == "!=" {
		return condTCPFlags([]string{"ALL"}, flags)
	}
	syn := slices.Contains(flags, "syn")
	return func(c *fwConn) matchResult { return matchIf(c.proto == "tcp" && syn) }
}

func (b *nftRule) network(r *evalRule, family int, field string, neg bool, values []any) {
	switch field {
	case "saddr", "daddr":
		set, ok := nftAddrs(values)
		if !ok {
			r.when(condUnsure)
			return
		}
		if neg {
			set = allAddrs(family).minus(set)
		}
		if field == "saddr" {
			r.from(set)
			return
		}
		r.dst = set
		r.when(condDst(set))
	case "protocol", "nexthdr":
		r.when(negateIf(neg, nftProtoCond(r, neg, values)))
	case "version":
	default:
		r.when(condUnsure)
	}
}

// nftProtoCond matches the transport protocol.
func nftProtoCond(r *evalRule, neg bool, values []any) fwCond {
	var protos []string
	for _, v := range values {
		switch v := v.(type) {
		case string:
			protos = append(protos, protoName(v))
		case float64:
			protos = append(protos, map[float64]string{6: "tcp", 17: "udp"}[v])
		default:
			return condUnsure
		}
	}
	if len(protos) == 1 && !neg {
		r.proto = protos[0]
	}
	return condProto(protos...)
}

func (b *nftRule) meta(r *evalRule, m map[string]any, neg bool, values []any) {
	names := nftStrings(values)
	complete := len(names) == len(values)
	key, _ := m["key"].(string)
	switch {
	case key == "l4proto":
		r.when(negateIf(neg, nftProtoCond(r, neg, values)))
	case !complete:
		r.when(condUnsure)
	case key == "iifname" || key == "iif" || key == "oifname" || key == "oif":
		b.parser.rs.ifaces = append(b.parser.rs.ifaces, names...)
		r.when(negateIf(neg, condIface(key[0] == 'o', names)))
	case key == "nfproto" || key == "protocol":
		r.when(negateIf(neg, nftFamilyCond(names)))
	case key == "pkttype" && len(names) == 1:
		r.when(negateIf(neg, condPacketType(names[0])))
	case key == "iiftype" && len(names) == 1 && names[0] == "loopback":
		r.when(negateIf(neg, condNever))
	default:
		r.when(condUnsure)
	}
}

func nftFamilyCond(names []string) fwCond {
	v4 := slices.Contains(names, "ipv4") || slices.Contains(names, "ip")
	v6 := slices.Contains(names, "ipv6") || slices.Contains(names, "ip6")
	return func(c *fwConn) matchResult { return matchIf((v4 && c.family == 4) || (v6 && c.family == 6)) }
}

func (b *nftRule) ct(r *evalRule, m map[string]any, neg bool, values []any) {
	names := nftStrings(values)
	key, _ := m["key"].(string)
	switch {
	case (key == "state" || key == "status") && len(names) == len(values) && len(names) > 0:
		if key == "status" && slices.ContainsFunc(names, func(s string) bool { return s != "dnat" && s != "snat" }) {
			r.when(condUnsure)
			return
		}
		r.when(negateIf(neg, condState(names)))
	case key == "direction" && len(names) == 1:
		r.when(negateIf(neg, func(*fwConn) matchResult { return matchIf(names[0] == "original") }))
	case key == "proto-dst" && m["dir"] == "original":
		spans, ok := nftSpans("==", values)
		if !ok {
			r.when(condUnsure)
			return
		}
		b.parser.rs.addEdges(spans)
		r.when(negateIf(neg, condOrigPort(spans)))
	default:
		r.when(condUnsure)
	}
}

// nftFib handles "fib daddr type local" and reverse path filtering ("fib
// saddr . iif oif missing"), which is for spoofed packets.
func nftFib(m map[string]any, neg bool, values []any) fwCond {
	flags := nftStrings(m["flags"])
	names := nftStrings(values)
	switch {
	case m["result"] == "type" && slices.Equal(flags, []string{"daddr"}) && len(names) == len(values):
		return negateIf(neg, condDstType(names))
	case m["result"] == "oif" && slices.Contains(flags, "saddr"):
		return condSome
	}
	return condUnsure
}

// nftMasked handles "tcp flags & (fin|syn) == syn".
func nftMasked(v any, neg bool, values []any) fwCond {
	sides, _ := v.([]any)
	if len(sides) != 2 || asMap(asMap(sides[0])["payload"])["field"] != "flags" {
		return condUnsure
	}
	mask, want := nftFlagList(sides[1]), []string{}
	for _, x := range values {
		want = append(want, nftFlagList(x)...)
	}
	if len(mask) == 0 {
		return condUnsure
	}
	return negateIf(neg, condTCPFlags(mask, want))
}

// nftFlagList reads TCP flags: a name, a list, or names joined with "|".
func nftFlagList(v any) []string {
	if joined, ok := asMap(v)["|"].([]any); ok {
		var out []string
		for _, x := range joined {
			out = append(out, nftFlagList(x)...)
		}
		return out
	}
	return nftStrings(v)
}

// ── values ───────────────────────────────────────────────────────────────────

// nftPort reads a port number.
func nftPort(v any) (uint16, bool) {
	n, ok := v.(float64)
	if !ok || n < 0 || n > math.MaxUint16 || n != math.Trunc(n) {
		return 0, false
	}
	return uint16(n), true
}

// nftSpans reads ports, for a comparison as the range it stands for.
func nftSpans(op string, values []any) ([]portSpan, bool) {
	var out []portSpan
	for _, v := range values {
		s, ok := nftSpan(v)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	if op == "==" || op == "!=" || op == "in" || op == "" {
		return out, true
	}
	if len(out) != 1 || out[0].lo != out[0].hi {
		return nil, false
	}
	n := out[0].lo
	switch {
	case op == "<=":
		return []portSpan{{0, n}}, true
	case op == ">=":
		return []portSpan{{n, math.MaxUint16}}, true
	case op == "<" && n > 0:
		return []portSpan{{0, n - 1}}, true
	case op == ">" && n < math.MaxUint16:
		return []portSpan{{n + 1, math.MaxUint16}}, true
	}
	return nil, false
}

func nftSpan(v any) (portSpan, bool) {
	if r, ok := asMap(v)["range"].([]any); ok && len(r) == 2 {
		lo, ok1 := nftPort(r[0])
		hi, ok2 := nftPort(r[1])
		return portSpan{lo, hi}, ok1 && ok2 && lo <= hi
	}
	n, ok := nftPort(v)
	return portSpan{n, n}, ok
}

func nftAddrs(values []any) (addrSet, bool) {
	rs := make([]addrRange, 0, len(values))
	for _, v := range values {
		r, ok := nftAddr(v)
		if !ok {
			return nil, false
		}
		rs = append(rs, r)
	}
	return newAddrSet(rs...), true
}

func nftAddr(v any) (addrRange, bool) {
	if s, ok := v.(string); ok {
		if s == "*" {
			return addrRange{}, false
		}
		return parseAddrRange(s)
	}
	m := asMap(v)
	if p := asMap(m["prefix"]); p != nil {
		s, _ := p["addr"].(string)
		bits, ok := p["len"].(float64)
		a, err := netip.ParseAddr(s)
		if err != nil || !ok || bits < 0 || int(bits) > a.BitLen() {
			return addrRange{}, false
		}
		return prefixRange(netip.PrefixFrom(a, int(bits))), true
	}
	if r, ok := m["range"].([]any); ok && len(r) == 2 {
		lo, _ := r[0].(string)
		hi, _ := r[1].(string)
		return parseAddrRange(lo + "-" + hi)
	}
	return addrRange{}, false
}

// nftNatTarget reads {"addr": "172.17.0.2", "port": 80}. A target picked
// from a map is one of several.
func nftNatTarget(m map[string]any) natTarget {
	var t natTarget
	if v, given := m["addr"]; given {
		s, _ := v.(string)
		a, err := netip.ParseAddr(s)
		t.addr, t.unsure = a.Unmap(), err != nil
		if t.unsure && !nftMapAddrs(v, &t.addrs) {
			t.addrs, t.anywhere = nil, true
		}
	}
	if v, given := m["port"]; given {
		span, ok := nftSpan(v)
		t.port, t.unsure = span.lo, t.unsure || !ok || span.lo != span.hi
		if span.hi != span.lo {
			t.last = span.hi
		}
	}
	return t
}

// nftMapAddrs collects the addresses of a map written in the rule, such as
// kube-proxy's "numgen random mod 2 map { 0 : 10.1.0.5, 1 : 10.1.0.6 }". It
// returns false when the map is a named one.
func nftMapAddrs(v any, out *[]netip.Addr) bool {
	data, ok := asMap(asMap(v)["map"])["data"]
	if !ok {
		return false
	}
	elems, ok := asMap(data)["set"].([]any)
	if !ok || len(elems) == 0 {
		return false
	}
	for _, e := range elems {
		pair, _ := e.([]any)
		if len(pair) != 2 {
			return false
		}
		s, _ := pair[1].(string)
		if parts, ok := asMap(pair[1])["concat"].([]any); ok && len(parts) > 0 {
			s, _ = parts[0].(string)
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return false
		}
		*out = append(*out, a.Unmap())
	}
	return true
}
