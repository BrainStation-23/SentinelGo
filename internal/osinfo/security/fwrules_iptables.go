package security

// iptables-save and ip6tables-save into the rule model of fwrules.go (#748).

import (
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// iptablesHooks are the built-in chains a connection from the network passes.
var iptablesHooks = map[string]string{
	"PREROUTING": hookPrerouting, "INPUT": hookInput, "FORWARD": hookForward,
}

// iptablesPrios is the order the kernel calls the tables in, as nftables
// priorities. PREROUTING of nat runs at -100.
var iptablesPrios = map[string]int{"raw": -300, "mangle": -150, "nat": -100, "filter": 0, "security": 50}

// iptablesSave is the parsed output of one iptables-save command.
type iptablesSave struct {
	// nft: the rules live in nftables, so `nft list ruleset` shows them too.
	nft    bool
	tables []string // the tables it has
}

// iptablesParser adds one iptables-save output to a ruleset.
type iptablesParser struct {
	rs     *ruleset
	family int
	save   iptablesSave
	name   string // the table being read
	table  *ruleTable
	policy map[string]string
}

// addIptablesSave parses iptables-save (family 4) or ip6tables-save (6) into
// rs. ok is false when the output is cut off or isn't a rule listing; rs is
// then left as it was. Empty output means there are no tables.
func (rs *ruleset) addIptablesSave(out string, family int) (save iptablesSave, ok bool) {
	next := *rs
	next.bases, next.edges, next.ifaces = slices.Clip(rs.bases), slices.Clip(rs.edges), slices.Clip(rs.ifaces)
	p := iptablesParser{rs: &next, family: family}
	for _, line := range strings.Split(out, "\n") {
		if !p.line(strings.TrimSpace(line)) {
			return iptablesSave{}, false
		}
	}
	if p.table != nil {
		return iptablesSave{}, false // no COMMIT: cut off
	}
	*rs = next
	return p.save, true
}

func (p *iptablesParser) line(line string) bool {
	switch {
	case line == "":
	case line[0] == '#':
		if strings.Contains(line, "nf_tables") || strings.Contains(line, "iptables-nft-save") || strings.Contains(line, "ip6tables-nft-save") {
			p.save.nft = true
		}
	case line[0] == '*':
		p.name, p.table, p.policy = line[1:], &ruleTable{chains: map[string][]evalRule{}}, map[string]string{}
	case p.table == nil:
		return false
	case line == "COMMIT":
		p.commit()
	case line[0] == ':':
		if f := strings.Fields(line[1:]); len(f) >= 2 {
			p.policy[f[0]] = f[1]
			p.table.chains[f[0]] = nil
		}
	default:
		p.rule(line)
	}
	return true
}

// commit adds the finished table's built-in chains to the ruleset.
func (p *iptablesParser) commit() {
	p.save.tables = append(p.save.tables, p.name)
	prio, known := iptablesPrios[p.name]
	for _, chain := range []string{"PREROUTING", "INPUT", "FORWARD"} {
		policy, ok := p.policy[chain]
		if !ok || !known {
			continue
		}
		p.rs.bases = append(p.rs.bases, baseChain{
			table: p.table, chain: chain, family: p.family, hook: iptablesHooks[chain],
			prio: prio, nat: p.name == "nat", drops: policy == "DROP",
		})
	}
	p.table = nil
}

func (p *iptablesParser) rule(line string) {
	f := splitQuoted(line)
	if len(f) > 0 && strings.HasPrefix(f[0], "[") {
		f = f[1:] // counters, from iptables-save -c
	}
	if len(f) < 2 || f[0] != "-A" {
		return
	}
	a := iptablesArgs{args: f[2:], parser: p}
	a.parse()
	p.table.chains[f[1]] = append(p.table.chains[f[1]], a.rule)
}

// iptablesArgs parses the arguments of one rule.
type iptablesArgs struct {
	args   []string
	parser *iptablesParser
	rule   evalRule
}

// next takes the next argument, "" at the end.
func (a *iptablesArgs) next() string {
	if len(a.args) == 0 {
		return ""
	}
	s := a.args[0]
	a.args = a.args[1:]
	return s
}

func (a *iptablesArgs) parse() {
	neg := false
	for len(a.args) > 0 {
		switch opt := a.next(); opt {
		case "!":
			neg = true
			continue
		case "-j", "--jump":
			a.verdict(a.next())
			return // everything after it belongs to the target
		case "-g", "--goto":
			a.rule.verdict, a.rule.target = ruleGoto, a.next()
			return
		case "-m", "--match":
			a.module(a.next())
		default:
			a.match(opt, neg)
		}
		neg = false
	}
}

// module notes a match module that narrows the rule without an option.
func (a *iptablesArgs) module(name string) {
	switch name {
	case "socket":
		a.rule.when(condUnsure)
	case "rpfilter":
		// Reverse path filtering: it's for spoofed packets. An ordinary
		// connection isn't decided by it.
		a.rule.when(condSome)
		a.skipValues()
	case "rt":
		// IPv6 routing headers. Ordinary connections have none.
		a.rule.when(condNever)
		a.skipValues()
	}
}

// skipValues drops a match's remaining options, up to the next one that
// starts another match or the target.
func (a *iptablesArgs) skipValues() {
	for len(a.args) > 0 && !slices.Contains([]string{"-m", "-j", "-g", "!"}, a.args[0]) {
		a.next()
	}
}

// unsure marks a match that isn't understood and drops its values.
func (a *iptablesArgs) unsure() {
	a.rule.when(condUnsure)
	for len(a.args) > 0 && !strings.HasPrefix(a.args[0], "-") && a.args[0] != "!" {
		a.next()
	}
}

// match parses one option and its value.
func (a *iptablesArgs) match(opt string, neg bool) {
	when := func(c fwCond) { a.rule.when(negateIf(neg, c)) }
	switch opt {
	case "-p", "--protocol":
		a.protocol(a.next(), neg)
	case "-s", "--source", "--src-range":
		a.source(a.next(), neg)
	case "-d", "--destination", "--dst-range":
		a.destination(a.next(), neg)
	case "-i", "--in-interface":
		when(condIface(false, a.iface(a.next())))
	case "-o", "--out-interface":
		when(condIface(true, a.iface(a.next())))
	case "--dport", "--destination-port", "--dports", "--destination-ports":
		a.dport(a.next(), neg)
	case "--sport", "--source-port", "--sports", "--source-ports":
		a.next()
		a.rule.when(condSome)
	case "--ctorigdstport":
		if spans, ok := parseSpans(a.next()); ok {
			a.parser.rs.addEdges(spans)
			when(condOrigPort(spans))
			return
		}
		a.rule.when(condUnsure)
	case "--ctstate", "--state":
		when(condState(strings.Split(a.next(), ",")))
	case "--ctdir":
		original := strings.EqualFold(a.next(), "ORIGINAL")
		when(func(*fwConn) matchResult { return matchIf(original) })
	case "--dst-type":
		when(condDstType(strings.Split(a.next(), ",")))
	case "--syn":
		when(condTCPFlags([]string{"FIN", "SYN", "RST", "ACK"}, []string{"SYN"}))
	case "--tcp-flags":
		mask, want := a.next(), a.next()
		when(condTCPFlags(strings.Split(mask, ","), strings.Split(want, ",")))
	case "--pkt-type":
		when(condPacketType(a.next()))
	case "--comment":
		a.next()
	case "-f", "--fragment":
		when(condNever)
	default:
		a.unsure()
	}
}

// condPacketType matches the link-layer packet type: a connection's packets
// are addressed to the host.
func condPacketType(kind string) fwCond {
	if strings.EqualFold(kind, "unicast") || strings.EqualFold(kind, "host") {
		return func(*fwConn) matchResult { return matchAll }
	}
	return condDstType([]string{kind})
}

var protoNames = map[string]string{"6": "tcp", "17": "udp", "0": "all"}

func protoName(s string) string {
	s = strings.ToLower(s)
	if n, ok := protoNames[s]; ok {
		return n
	}
	return s
}

func (a *iptablesArgs) protocol(s string, neg bool) {
	proto := protoName(s)
	if proto == "all" {
		return
	}
	if !neg {
		a.rule.proto = proto
	}
	a.rule.when(negateIf(neg, condProto(proto)))
}

// parseAddrList parses a comma-separated address list; ok is false when an item
// isn't an address.
func parseAddrList(s string) (addrSet, bool) {
	var rs []addrRange
	for _, item := range strings.Split(s, ",") {
		r, ok := parseAddrRange(item)
		if !ok {
			return nil, false
		}
		rs = append(rs, r)
	}
	return newAddrSet(rs...), true
}

func (a *iptablesArgs) source(s string, neg bool) {
	set, ok := parseAddrList(s)
	if !ok {
		a.rule.when(condUnsure)
		return
	}
	if neg {
		set = allAddrs(a.parser.family).minus(set)
	}
	a.rule.from(set)
}

func (a *iptablesArgs) destination(s string, neg bool) {
	set, ok := parseAddrList(s)
	if !ok {
		a.rule.when(condUnsure)
		return
	}
	if neg {
		set = allAddrs(a.parser.family).minus(set)
	}
	a.rule.dst = set
	a.rule.when(condDst(set))
}

func (a *iptablesArgs) iface(name string) []string {
	a.parser.rs.ifaces = append(a.parser.rs.ifaces, name)
	return []string{name}
}

func (a *iptablesArgs) dport(s string, neg bool) {
	spans, ok := parseSpans(s)
	if !ok {
		a.rule.when(condUnsure)
		return
	}
	a.parser.rs.addEdges(spans)
	if !neg {
		a.rule.ports = spans
	}
	a.rule.when(negateIf(neg, condPort(spans)))
}

// parseSpans parses "22", "80,443" or "5900:5906"; an open end means the
// first or last port.
func parseSpans(s string) ([]portSpan, bool) {
	var out []portSpan
	for _, item := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(item, ":")
		if isRange && lo == "" {
			lo = "0"
		}
		if isRange && hi == "" {
			hi = "65535"
		}
		if isRange {
			lo += ":" + hi
		}
		from, to, ok := parsePortRange(lo, ":")
		if !ok {
			return nil, false
		}
		out = append(out, portSpan{from, to})
	}
	return out, true
}

// neutralTargets change or note a packet and let the chain go on.
var neutralTargets = map[string]bool{
	"LOG": true, "NFLOG": true, "ULOG": true, "MARK": true, "CONNMARK": true, "AUDIT": true, "TRACE": true,
	"CT": true, "NOTRACK": true, "SET": true, "TCPMSS": true, "CLASSIFY": true, "DSCP": true, "TOS": true,
	"TTL": true, "HL": true, "CHECKSUM": true, "SECMARK": true, "CONNSECMARK": true, "TEE": true, "RATEEST": true,
	"MASQUERADE": true, "SNAT": true, "ECN": true, "HMARK": true,
}

// verdict parses the rule's target and its options.
func (a *iptablesArgs) verdict(target string) {
	r := &a.rule
	_, userChain := a.parser.table.chains[target]
	switch {
	case userChain:
		r.verdict, r.target = ruleJump, target
	case target == "ACCEPT":
		r.verdict = ruleAccept
	case target == "DROP" || target == "REJECT":
		r.verdict = ruleDrop
	case target == "RETURN":
		r.verdict = ruleReturn
	case target == "DNAT" || target == "REDIRECT":
		a.natTarget()
	case neutralTargets[target]:
		r.verdict = ruleOther
	default:
		r.verdict = ruleUnsure
	}
}

// natTarget parses "--to-destination 172.17.0.2:80" and "--to-ports 8080".
func (a *iptablesArgs) natTarget() {
	r := &a.rule
	r.verdict = ruleNAT
	given := false
	for len(a.args) > 0 {
		switch a.next() {
		case "--to-destination":
			r.nat.unsure = r.nat.unsure || given // several: one is picked per connection
			given = true
			r.nat.parse(a.next())
		case "--to-ports", "--to-port":
			spans, ok := parseSpans(strings.ReplaceAll(a.next(), "-", ":"))
			if !ok {
				r.nat.unsure = true
				continue
			}
			r.nat.port = spans[0].lo
			if spans[0].lo != spans[0].hi {
				r.nat.last, r.nat.unsure = spans[0].hi, true
			}
		}
	}
}

// parse reads a DNAT destination: "addr", "addr:port", "[addr]:port", or
// ranges of either, of which one is picked per connection.
func (t *natTarget) parse(s string) {
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		t.addr = a.Unmap()
		return
	}
	host, port := s, ""
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
	}
	host = strings.Trim(host, "[]")
	if first, _, isRange := strings.Cut(host, "-"); isRange {
		host, t.unsure, t.anywhere = strings.Trim(first, "[]"), true, true
	}
	if first, last, isRange := strings.Cut(port, "-"); isRange {
		port, t.unsure = first, true
		n, err := strconv.ParseUint(last, 10, 16)
		if err != nil {
			n = math.MaxUint16
		}
		t.last = uint16(n)
	}
	a, err := netip.ParseAddr(host)
	n, perr := strconv.ParseUint(port, 10, 16)
	if (err != nil && host != "") || (perr != nil && port != "") {
		t.unsure, t.anywhere = true, true
		return
	}
	t.addr, t.port = a.Unmap(), uint16(n)
}
