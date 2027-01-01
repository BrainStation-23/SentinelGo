package security

// The macOS verdict for a port: the Application Firewall's answer for the
// listening program together with the pf packet filter's for the port (#752).
// No OS suffix so it is tested everywhere; firewall_darwin.go runs the
// commands.

import (
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// ── Application Firewall ─────────────────────────────────────────────────────

// alfState is the Application Firewall's settings. Its verdicts are about
// programs, for every address and both families.
type alfState struct {
	known    bool // its state could be read
	enabled  bool
	blockAll bool
	apps     map[string]string // program or .app bundle → verdict
	listed   bool              // apps could be read

	// Signed software that is let in without an entry.
	allowBuiltIn, allowDownloaded bool
	// signedBy checks a program's signature; nil when it can't be checked.
	signedBy func(program string) codeSigner
}

// codeSigner is who signed a program, as far as the firewall tells apart.
type codeSigner int

const (
	signerOther      codeSigner = iota // unsigned, ad hoc, not valid, or not known
	signerApple                        // part of macOS
	signerDownloaded                   // Developer ID or the App Store
)

var alfAppLine = regexp.MustCompile(`^\s*\d+\s*:\s*(/.*?)\s*$`)

// parseALFApps reads `socketfilterfw --listapps`: a numbered program or
// bundle path, and on the next line what happens to its connections. ok is
// false when the output isn't a listing.
func parseALFApps(out string) (apps map[string]string, ok bool) {
	apps = map[string]string{}
	current := ""
	for _, line := range strings.Split(out, "\n") {
		l := strings.ToLower(line)
		if strings.Contains(l, "total number of apps") {
			ok = true
			continue
		}
		if m := alfAppLine.FindStringSubmatch(line); m != nil {
			current = m[1]
			addALFApp(apps, current, firewallUnknown) // until its state is read
			continue
		}
		if current == "" {
			continue
		}
		switch {
		case strings.Contains(l, "allow incoming connections"):
			apps[current] = mergeALFState(apps[current], firewallAllowed)
		case strings.Contains(l, "block incoming connections"):
			apps[current] = mergeALFState(apps[current], firewallBlocked)
		default:
			continue
		}
		current = ""
	}
	return apps, ok
}

func addALFApp(apps map[string]string, program, state string) {
	if _, seen := apps[program]; !seen {
		apps[program] = state
	}
}

// mergeALFState joins two entries for one program: unless they agree, which
// one counts isn't known.
func mergeALFState(old, state string) string {
	if old == firewallUnknown || old == state {
		return state
	}
	return firewallUnknown
}

// parseALFAllowSigned reads `socketfilterfw --getallowsigned`: one line for
// built-in and one for downloaded signed software.
func parseALFAllowSigned(out string) (builtIn, downloaded bool) {
	for _, line := range strings.Split(strings.ToLower(out), "\n") {
		on := strings.Contains(line, "enabled")
		switch {
		case strings.Contains(line, "built-in"):
			builtIn = on
		case strings.Contains(line, "downloaded"):
			downloaded = on
		}
	}
	return builtIn, downloaded
}

// appBundle returns the innermost .app bundle whose program this is, such as
// "/Applications/X.app" for "/Applications/X.app/Contents/MacOS/X". main
// reports whether it's the bundle's main program going by its name; a tool
// that comes with it may not be covered by the bundle's entry.
func appBundle(program string) (bundle string, main bool) {
	dir, name := path.Split(program)
	bundle, ok := strings.CutSuffix(dir, "/Contents/MacOS/")
	if !ok || !strings.HasSuffix(bundle, ".app") {
		return "", false
	}
	return bundle, strings.TrimSuffix(path.Base(bundle), ".app") == name
}

// entry finds the explicit entry for a program: its own path, its bundle's,
// or the bundle's main program's.
func (a alfState) entry(program string) (state string, found bool) {
	if state, found = a.apps[program]; found {
		return state, true
	}
	bundle, main := appBundle(program)
	if bundle == "" {
		return "", false
	}
	if state, found = a.apps[bundle]; found && !main {
		return firewallUnknown, true
	}
	return state, found
}

// check is the Application Firewall's answer for a listening program. A
// program without an entry that isn't let in automatically makes macOS ask
// the user, which the settings don't show.
func (a alfState) check(program string) firewallResult {
	switch {
	case !a.known:
		return unknownResult(reasonUnreadable)
	case !a.enabled:
		return firewallResult{verdict: firewallDisabled}
	case a.blockAll:
		return firewallResult{verdict: firewallBlocked}
	case !a.listed || !strings.HasPrefix(program, "/") || program == launchd:
		// launchd holds the sockets of services that start on demand. Which
		// program the firewall then goes by isn't documented.
		return unknownResult(reasonPerAppFirewall)
	}
	state, found := a.entry(program)
	if !found && a.signedBy != nil && (a.allowBuiltIn || a.allowDownloaded) {
		signer := a.signedBy(program)
		if (signer == signerApple && a.allowBuiltIn) || (signer == signerDownloaded && a.allowDownloaded) {
			state = firewallAllowed
		}
	}
	switch state {
	case firewallAllowed:
		r := firewallResult{verdict: firewallAllowed}
		r.scope.widen(remoteAny)
		return r
	case firewallBlocked:
		return firewallResult{verdict: firewallBlocked}
	}
	return unknownResult(reasonPerAppFirewall)
}

const launchd = "/sbin/launchd"

// ── pf ───────────────────────────────────────────────────────────────────────

// pfState is the packet filter's rules in force.
type pfState struct {
	known   bool // its state and rules could be read
	enabled bool
	rules   []pfRule
	// redirects: there are rdr rules, so a port may be reached through
	// another one.
	redirects bool
	host      *ruleHost
	// skipped are the interfaces pf ignores.
	skipped     []string
	skipUnknown bool
}

// pfRule is a filter rule, or an anchor with the rules under it.
type pfRule struct {
	evalRule // verdict is ruleAccept, ruleDrop or ruleJump for an anchor
	quick    bool
	anchor   []pfRule
}

// pfReader lists rules: pfctl with the given arguments. ok is false when it
// failed.
type pfReader func(args ...string) (out string, ok bool)

// maxPFAnchors bounds the anchors read, each with its own pfctl call.
const maxPFAnchors = 32

// readPF reads pf's state and rules.
func readPF(run pfReader, host *ruleHost) pfState {
	st := pfState{host: host}
	info, ok := run("-s", "info")
	if !ok {
		return st
	}
	switch {
	case strings.Contains(info, "Status: Enabled"):
		st.enabled = true
	case strings.Contains(info, "Status: Disabled"):
		st.known = true
		return st
	default:
		return st
	}
	l := pfLoader{run: run}
	st.rules, st.known = l.load("")
	st.redirects = l.redirects
	ifaces, ok := run("-v", "-s", "Interfaces")
	st.skipUnknown = !ok
	for _, line := range strings.Split(ifaces, "\n") {
		if name, flags, _ := strings.Cut(strings.TrimSpace(line), " "); strings.Contains(flags, "(skip)") {
			st.skipped = append(st.skipped, name)
		}
	}
	return st
}

// skips reports whether pf ignores an interface ("set skip on"), given by
// name or by kind, such as "en".
func (st pfState) skips(iface string) bool {
	return slices.Contains(st.skipped, iface) || slices.Contains(st.skipped, strings.TrimRight(iface, "0123456789"))
}

type pfLoader struct {
	run       pfReader
	anchors   int
	redirects bool
}

// load reads the rules of an anchor, "" for the main ruleset, and of the
// anchors in it.
func (l *pfLoader) load(anchor string) ([]pfRule, bool) {
	l.anchors++
	if l.anchors > maxPFAnchors {
		return nil, false
	}
	var at []string
	if anchor != "" {
		at = []string{"-a", anchor}
	}
	out, ok := l.run(append(at, "-sr")...)
	if !ok {
		return nil, false
	}
	nat, ok := l.run(append(at, "-sn")...)
	if !ok {
		return nil, false
	}
	for _, line := range strings.Split(nat, "\n") {
		l.redirects = l.redirects || strings.HasPrefix(line, "rdr ")
	}
	var rules []pfRule
	for _, line := range strings.Split(out, "\n") {
		r, name, ok := parsePFRule(line)
		if !ok {
			continue
		}
		if r.verdict == ruleJump {
			r.anchor = l.anchorRules(anchor, name)
		}
		rules = append(rules, r)
	}
	return rules, true
}

// unreadablePF stands for rules that couldn't be read. Some may be quick, so
// no later rule can settle it.
var unreadablePF = []pfRule{{evalRule: evalRule{verdict: ruleUnsure}, quick: true}}

// anchorRules reads the anchor a rule refers to: a name below the current
// one, or "name/*" for every anchor below name.
func (l *pfLoader) anchorRules(parent, name string) []pfRule {
	full := name
	if rest, absolute := strings.CutPrefix(name, "/"); absolute {
		full = rest
	} else if parent != "" {
		full = parent + "/" + name
	}
	base, all := strings.CutSuffix(full, "*")
	if name == "" || (!all && strings.Contains(full, "*")) {
		return unreadablePF // written in place, without a name
	}
	if !all {
		if rules, ok := l.load(full); ok {
			return rules
		}
		return unreadablePF
	}
	return l.childRules(strings.TrimSuffix(base, "/"))
}

// childRules reads every anchor below base, "" for the top.
func (l *pfLoader) childRules(base string) []pfRule {
	args := []string{"-sA"}
	if base != "" {
		args = []string{"-a", base, "-sA"}
	}
	out, ok := l.run(args...)
	if !ok {
		return unreadablePF
	}
	var rules []pfRule
	for _, child := range strings.Fields(out) {
		// Names are printed from the root.
		if base != "" && !strings.HasPrefix(child, base+"/") {
			child = base + "/" + child
		}
		got, ok := l.load(child)
		if !ok {
			return unreadablePF
		}
		rules = append(rules, got...)
	}
	return rules
}

// pfTokens splits a rule, with quoted names, lists and options in brackets
// kept whole.
var pfTokens = regexp.MustCompile(`"[^"]*"|\([^)]*\)|\{[^}]*\}|<[^>]*>|\S+`)

// parsePFRule reads a line of `pfctl -sr`. ok is false for lines that don't
// filter inbound connections. name is the anchor's.
func parsePFRule(line string) (r pfRule, name string, ok bool) {
	p := pfParser{args: pfTokens.FindAllString(line, -1)}
	switch p.next() {
	case "pass":
		p.rule.verdict = ruleAccept
	case "block":
		p.rule.verdict = ruleDrop
	case "anchor":
		p.rule.verdict = ruleJump
		if n := p.peek(); strings.HasPrefix(n, `"`) {
			name = strings.Trim(p.next(), `"`)
		}
	default: // scrub, scrub-anchor, comments
		return pfRule{}, "", false
	}
	for len(p.args) > 0 {
		if p.token(p.next()); p.out {
			return pfRule{}, "", false
		}
	}
	return p.rule, name, true
}

type pfParser struct {
	args []string
	rule pfRule
	out  bool // the rule is for outbound traffic
}

func (p *pfParser) next() string {
	if len(p.args) == 0 {
		return ""
	}
	a := p.args[0]
	p.args = p.args[1:]
	return a
}

func (p *pfParser) peek() string {
	if len(p.args) == 0 {
		return ""
	}
	return p.args[0]
}

// pfNeutral don't limit which connections a rule is for.
var pfNeutral = map[string]bool{
	"in": true, "all": true, "drop": true, "return": true, "return-rst": true, "return-icmp": true, "return-icmp6": true,
	"log": true, "keep": true, "modulate": true, "synproxy": true, "no": true, "state": true, "allow-opts": true,
}

func (p *pfParser) token(t string) {
	when := p.rule.when
	switch t {
	case "out":
		p.out = true
	case "quick":
		p.rule.quick = true
	case "on":
		p.iface()
	case "inet":
		when(condFamily(4))
	case "inet6":
		when(condFamily(6))
	case "proto":
		p.proto(p.next())
	case "from":
		p.address(true)
	case "to":
		p.address(false)
	case "port":
		spans, neg, ok := p.ports()
		if !ok {
			when(condUnsure)
			return
		}
		when(negateIf(neg, condPort(spans)))
	case "flags":
		p.flags(p.next())
	case "label", "tag", "queue", "rtable", "tos", "set-tos":
		if t == "tos" {
			when(condUnsure)
		}
		p.next()
	case "probability":
		p.next()
		when(condSome)
	default:
		p.other(t)
	}
}

// other handles options in brackets and words that aren't modelled.
func (p *pfParser) other(t string) {
	if strings.HasPrefix(t, "(") {
		// State options; limits such as max-src-conn turn connections away.
		// After "return" or "log" they say how.
		if strings.Contains(t, "max") || strings.Contains(t, "overload") {
			p.rule.when(condUnsure)
		}
		return
	}
	if !pfNeutral[t] {
		p.rule.when(condUnsure)
	}
}

func (p *pfParser) iface() {
	neg := p.peek() == "!"
	if neg {
		p.next()
	}
	name := p.next()
	p.rule.when(negateIf(neg, condPFIface(name)))
}

// condPFIface matches an interface: en0, or en for all of its kind. Another
// name without a number may be a group of interfaces.
func condPFIface(name string) fwCond {
	numbered := strings.ContainsAny(name, "0123456789")
	return func(c *fwConn) matchResult {
		switch {
		case name == c.iif:
			return matchAll
		case numbered:
			return matchNone
		case strings.TrimRight(c.iif, "0123456789") == name:
			return matchAll
		case name == "lo":
			return matchNone
		}
		return matchUnsure
	}
}

func (p *pfParser) proto(name string) {
	switch name {
	case "tcp", "udp":
		p.rule.proto = name
		p.rule.when(condProto(name))
	case "icmp", "icmp6", "ipv6-icmp", "igmp", "esp", "ah", "gre":
		p.rule.when(condNever)
	default:
		p.rule.when(condUnsure)
	}
}

func (p *pfParser) flags(spec string) {
	if spec == "any" {
		return
	}
	want, mask, ok := strings.Cut(spec, "/")
	if !ok {
		p.rule.when(condUnsure)
		return
	}
	names := map[rune]string{'F': "FIN", 'S': "SYN", 'R': "RST", 'P': "PSH", 'A': "ACK", 'U': "URG", 'E': "ECE", 'W': "CWR"}
	list := func(s string) (out []string) {
		for _, f := range s {
			out = append(out, names[f])
		}
		return out
	}
	// pf checks flags on TCP only.
	tcp := condTCPFlags(list(mask), list(want))
	p.rule.when(func(c *fwConn) matchResult {
		if c.proto != "tcp" {
			return matchAll
		}
		return tcp(c)
	})
}

// address reads the host part after "from" or "to", and a source port.
func (p *pfParser) address(from bool) {
	neg := p.peek() == "!"
	if neg {
		p.next()
	}
	host := p.next()
	set, ok := addrSet(nil), true
	switch host {
	case "any":
		set = allAddrs(4).union(allAddrs(6))
	case "no-route", "urpf-failed":
		p.rule.when(condSome)
		host = "any"
	default:
		r, isAddr := parseAddrRange(strings.ReplaceAll(host, " ", ""))
		set, ok = newAddrSet(r), isAddr
	}
	switch {
	case !ok: // a table, an interface's addresses, a host name
		p.rule.when(condUnsure)
	case host == "any" && !neg:
	default:
		if neg {
			set = allAddrs(4).union(allAddrs(6)).minus(set)
		}
		if from {
			p.rule.from(set)
		} else {
			p.rule.when(condDst(set))
		}
	}
	if from && p.peek() == "port" {
		p.next()
		p.ports()
		p.rule.when(condSome)
	}
}

// ports reads "= 22", "5900:5910", "1000 >< 2000", "!= 80" or "> 1024".
func (p *pfParser) ports() (spans []portSpan, neg, ok bool) {
	first := p.next()
	if lo, hi, isRange := strings.Cut(first, ":"); isRange {
		a, ok1 := p.port(lo)
		b, ok2 := p.port(hi)
		return []portSpan{{a, b}}, false, ok1 && ok2
	}
	if op := first; strings.ContainsAny(op, "=<>!") {
		n, ok := p.port(p.next())
		switch op {
		case "=":
			return []portSpan{{n, n}}, false, ok
		case "!=":
			return []portSpan{{n, n}}, true, ok
		case "<":
			return []portSpan{{0, max(n, 1) - 1}}, false, ok && n > 0
		case "<=":
			return []portSpan{{0, n}}, false, ok
		case ">":
			return []portSpan{{min(n, 65534) + 1, 65535}}, false, ok && n < 65535
		case ">=":
			return []portSpan{{n, 65535}}, false, ok
		}
		return nil, false, false
	}
	a, ok1 := p.port(first)
	op := p.next()
	b, ok2 := p.port(p.next())
	switch {
	case !ok1 || !ok2 || a >= b:
		return nil, false, false
	case op == "><": // between, without the ends
		return []portSpan{{a + 1, b - 1}}, false, b-a > 1
	case op == "<>": // outside
		return []portSpan{{a, b}}, true, true
	}
	return nil, false, false
}

// port reads a number, or the name pfctl prints for a well-known one.
func (p *pfParser) port(s string) (uint16, bool) {
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return uint16(n), true
	}
	proto := p.rule.proto
	if proto == "" {
		proto = "tcp"
	}
	if s == "" || strings.ContainsAny(s, " \t") {
		return 0, false
	}
	n, err := net.LookupPort(proto, s)
	return uint16(n), err == nil && n > 0 // #nosec G115 -- LookupPort returns a port
}

// hasPFBlocks reports whether any rule can stop a connection.
func hasPFBlocks(rules []pfRule) bool {
	return slices.ContainsFunc(rules, func(r pfRule) bool {
		return r.verdict == ruleDrop || r.verdict == ruleUnsure || hasPFBlocks(r.anchor)
	})
}

// pfFlow is the connections going through the rules: the last rule that
// matches decides, unless one says "quick".
type pfFlow struct {
	conn        *fwConn
	open        addrSet // not decided by a quick rule yet
	pass, maybe addrSet

	// What a quick rule decided for only some connections of a source, or
	// perhaps decided. The others go on, so the source stays open, but no
	// later rule can take this back.
	keptPass  addrSet // some get in
	keptMaybe addrSet // some may get in
	doubt     addrSet // some may be stopped

	// The sources some rule of the current anchor matched, and those one may
	// have matched: an anchor's "quick" only counts for these.
	matched, maybeMatched addrSet
}

func (f *pfFlow) run(rules []pfRule) {
	for i := range rules {
		r := &rules[i]
		hit := f.open
		if r.hasSrc {
			hit = hit.intersect(r.src)
		}
		if hit.empty() {
			continue
		}
		m := r.matches(f.conn)
		if m == matchNone {
			continue
		}
		if r.verdict == ruleJump {
			f.enter(r, m, hit)
			continue
		}
		f.apply(r.verdict, m, hit)
		if m == matchAll {
			f.matched = f.matched.union(hit)
		} else {
			f.maybeMatched = f.maybeMatched.union(hit)
		}
		switch {
		case r.quick && m == matchAll:
			f.open = f.open.minus(hit)
		case r.quick:
			f.keep(r.verdict, m, hit)
		}
	}
}

// keep notes what a quick rule did that applies to only some connections, or
// perhaps to none.
func (f *pfFlow) keep(verdict string, m matchResult, hit addrSet) {
	switch {
	case verdict == ruleUnsure:
		f.keptMaybe = f.keptMaybe.union(hit)
		f.doubt = f.doubt.union(hit)
	case verdict == ruleAccept && m == matchSome:
		// An earlier rule may have stopped them.
		f.keptPass = f.keptPass.union(hit.minus(f.doubt))
		f.keptMaybe = f.keptMaybe.union(hit.intersect(f.doubt))
	case verdict == ruleAccept:
		f.keptMaybe = f.keptMaybe.union(hit)
	case m == matchUnsure:
		f.doubt = f.doubt.union(hit)
	}
}

// result joins what the last matching rules decided with what quick rules
// did before them.
func (f *pfFlow) result() flow {
	pass := f.pass.minus(f.doubt).union(f.keptPass)
	in := f.pass.union(f.maybe).union(f.keptPass).union(f.keptMaybe)
	return flow{in: in, maybe: in.minus(pass)}
}

func (f *pfFlow) apply(verdict string, m matchResult, hit addrSet) {
	switch {
	case verdict == ruleUnsure || m == matchUnsure:
		f.maybe = f.maybe.union(hit)
		f.pass = f.pass.minus(hit)
	case verdict == ruleAccept: // also when only some connections match
		f.pass = f.pass.union(hit)
		f.maybe = f.maybe.minus(hit)
	case m == matchAll:
		f.pass = f.pass.minus(hit)
		f.maybe = f.maybe.minus(hit)
	}
}

// enter runs an anchor's rules on the connections that match the anchor.
// Leaving a quick anchor ends the evaluation for the connections that some
// rule in it matched; the others go on.
func (f *pfFlow) enter(r *pfRule, m matchResult, hit addrSet) {
	if len(r.anchor) == 0 {
		return
	}
	if m != matchAll {
		f.apply(ruleUnsure, m, hit)
		f.maybeMatched = f.maybeMatched.union(hit)
		if r.quick || hasPFQuick(r.anchor) {
			f.keep(ruleUnsure, m, hit)
		}
		return
	}
	rest, matched, maybeMatched := f.open.minus(hit), f.matched, f.maybeMatched
	f.open, f.matched, f.maybeMatched = hit, nil, nil
	f.run(r.anchor)
	if r.quick {
		f.open = f.open.minus(f.matched)
		f.keep(ruleUnsure, matchUnsure, f.open.intersect(f.maybeMatched))
	}
	f.open = f.open.union(rest)
	f.matched, f.maybeMatched = f.matched.union(matched), f.maybeMatched.union(maybeMatched)
}

// hasPFQuick reports whether any rule ends the evaluation early.
func hasPFQuick(rules []pfRule) bool {
	return slices.ContainsFunc(rules, func(r pfRule) bool { return r.quick || hasPFQuick(r.anchor) })
}

// check is pf's answer for a port, disabled when it stops nothing.
func (st pfState) check(p shared.ListeningPort, family int) firewallResult {
	switch {
	case !st.known:
		return unknownResult(reasonUnreadable)
	case !st.enabled || !hasPFBlocks(st.rules):
		return firewallResult{verdict: firewallDisabled}
	}
	_, bound := listenerFamilies(p.Address, false)
	c := fwConn{family: family, proto: strings.ToLower(p.Protocol), port: p.Port, dst: bound, host: st.host}
	var out flow
	arrivals := st.host.arrivals
	if len(arrivals) == 0 {
		arrivals = []ruleArrival{{iface: "en0"}}
	}
	for _, a := range arrivals {
		c.iif = a.iface
		in := allAddrs(family).minus(loopbackAddrs)
		if a.sources != nil {
			in = in.intersect(a.sources)
		}
		if st.skips(a.iface) {
			out = out.join(flow{in: in})
			continue
		}
		f := pfFlow{conn: &c, open: in, pass: in}
		f.run(st.rules)
		out = out.join(f.result())
	}
	r := out.result(family)
	if r.verdict == firewallBlocked && (st.redirects || st.skipUnknown) {
		return unknownResult(reasonUnsupportedRule)
	}
	return r
}

// ── together ─────────────────────────────────────────────────────────────────

// macFirewall is everything that decides about inbound connections on macOS.
type macFirewall struct {
	alf alfState
	pf  pfState
	// otherFilter: another vendor's content filter is on. What it blocks
	// isn't known.
	otherFilter bool
}

// check joins the answers: a connection must get past all of them.
func (fw macFirewall) check(p shared.ListeningPort, family int) firewallResult {
	alf, pf := fw.alf.check(p.ProcessPath), fw.pf.check(p, family)
	switch {
	case alf.verdict == firewallBlocked || pf.verdict == firewallBlocked:
		return firewallResult{verdict: firewallBlocked}
	case fw.otherFilter:
		return unknownResult(reasonThirdParty)
	case alf.verdict == firewallUnknown:
		return alf
	case pf.verdict == firewallDisabled:
		return alf
	}
	return pf
}
