package security

// iptables and nftables rule set parsers (#715). No OS suffix so they are
// tested everywhere; firewall_linux.go calls them.

import (
	"regexp"
	"strings"
)

// inboundRules is what one packet filter does with inbound traffic.
type inboundRules struct {
	// filters: traffic no rule accepts is dropped, by the input policy or by
	// a catch-all DROP/REJECT that the input chain reaches.
	filters bool
	// drops: some rule drops or rejects inbound traffic, even if only for
	// one port or address. With filters false the rest is let in.
	drops bool
}

func (r inboundRules) merge(o inboundRules) inboundRules {
	return inboundRules{filters: r.filters || o.filters, drops: r.drops || o.drops}
}

// Rule verdicts, shared by both parsers.
const (
	ruleAccept = "accept"
	ruleDrop   = "drop" // DROP or REJECT
	ruleJump   = "jump"
	ruleReturn = "return"
	ruleOther  = "" // no verdict, e.g. a counter or log rule
)

// fwRule is one rule of a chain. catchAll rules match every packet.
type fwRule struct {
	verdict  string
	target   string // the chain a jump goes to
	catchAll bool
}

// fwChains maps chain names to their rules, in evaluation order.
type fwChains map[string][]fwRule

// maxChainDepth bounds how far jumps are followed, so a malformed listing
// with a loop can't recurse forever.
const maxChainDepth = 16

// isDockerChain reports whether Docker manages the chain. Its rules isolate
// containers; they say nothing about traffic to the host.
func isDockerChain(name string) bool { return strings.HasPrefix(strings.ToUpper(name), "DOCKER") }

// inbound evaluates the chain that inbound packets enter: verdict is what
// happens to a packet that only the catch-all rules match (ruleOther when
// it falls off the end, where the policy decides).
func (c fwChains) inbound(name string, depth int) (verdict string, drops bool) {
	if depth > maxChainDepth {
		return ruleOther, false
	}
	for _, r := range c[name] {
		v := r.verdict
		if v == ruleJump {
			if isDockerChain(r.target) {
				continue
			}
			var d bool
			v, d = c.inbound(r.target, depth+1)
			drops = drops || d
		} else if v == ruleDrop {
			drops = true
		}
		if !r.catchAll {
			continue
		}
		switch v {
		case ruleAccept, ruleDrop:
			return v, drops
		case ruleReturn:
			return ruleOther, drops
		}
	}
	return ruleOther, drops
}

// evaluate applies a base chain's policy to inbound's result.
func (c fwChains) evaluate(name string, policyDrops bool) inboundRules {
	verdict, drops := c.inbound(name, 0)
	return inboundRules{
		filters: verdict == ruleDrop || (verdict == ruleOther && policyDrops),
		drops:   drops || policyDrops,
	}
}

// ── iptables ─────────────────────────────────────────────────────────────────

// iptablesMatchesAll are the options of an `iptables -S` rule that don't
// narrow what it matches, with the number of values each takes.
var iptablesMatchesAll = map[string]int{
	"--comment": 1, "--reject-with": 1,
}

// parseIptablesInput parses `iptables -S`. ok is false without an INPUT
// chain, i.e. when the output isn't a filter table listing.
func parseIptablesInput(out string) (rules inboundRules, ok bool) {
	chains := fwChains{}
	policyDrops := false
	for _, line := range strings.Split(out, "\n") {
		f := splitQuoted(line)
		if len(f) < 3 {
			continue
		}
		switch {
		case f[0] == "-P" && f[1] == "INPUT":
			ok = true
			policyDrops = f[2] == "DROP"
		case f[0] == "-A":
			chains[f[1]] = append(chains[f[1]], parseIptablesRule(f[2:]))
		}
	}
	if !ok {
		return inboundRules{}, false
	}
	return chains.evaluate("INPUT", policyDrops), true
}

// parseIptablesRule parses a rule's arguments after "-A <chain>". A rule for
// everything but the loopback interface ("! -i lo") counts as a catch-all.
func parseIptablesRule(args []string) fwRule {
	r := fwRule{catchAll: true}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "-j" || a == "-g") && i+1 < len(args):
			i++
			switch args[i] {
			case "ACCEPT":
				r.verdict = ruleAccept
			case "DROP", "REJECT":
				r.verdict = ruleDrop
			case "RETURN":
				r.verdict = ruleReturn
			case "LOG", "NFLOG", "MARK", "CONNMARK", "AUDIT", "TRACE":
				r.verdict = ruleOther
			default:
				r.verdict, r.target = ruleJump, args[i]
			}
		case a == "!" && i+2 < len(args) && args[i+1] == "-i" && args[i+2] == "lo":
			i += 2
		case a == "-m" && i+1 < len(args) && args[i+1] == "comment":
			i++
		case iptablesMatchesAll[a] > 0:
			i += iptablesMatchesAll[a]
		case r.verdict == ruleOther || r.verdict == ruleJump || !strings.HasPrefix(a, "--"):
			// A match, or an argument of a target that doesn't decide.
			r.catchAll = false
		}
	}
	return r
}

// splitQuoted splits a line on spaces, keeping "quoted text" together.
func splitQuoted(line string) []string {
	var fields []string
	var b strings.Builder
	quoted, started := false, false
	for i := 0; i < len(line); i++ {
		switch ch := line[i]; {
		case ch == '\\' && quoted && i+1 < len(line):
			i++
			b.WriteByte(line[i])
		case ch == '"':
			quoted, started = !quoted, true
		case !quoted && (ch == ' ' || ch == '\t' || ch == '\r'):
			if started {
				fields = append(fields, b.String())
				b.Reset()
				started = false
			}
		default:
			b.WriteByte(ch)
			started = true
		}
	}
	if started {
		fields = append(fields, b.String())
	}
	return fields
}

// ── nftables ─────────────────────────────────────────────────────────────────

var (
	nftQuoted  = regexp.MustCompile(`"[^"]*"`)
	nftTable   = regexp.MustCompile(`^table\s+(?:(\w+)\s+)?(\S+)\s*\{$`)
	nftChain   = regexp.MustCompile(`^chain\s+(\S+)\s*\{$`)
	nftHook    = regexp.MustCompile(`^type\s+filter\s+hook\s+input\b`)
	nftPolicy  = regexp.MustCompile(`\bpolicy\s+(\w+)`)
	nftNeutral = regexp.MustCompile(`^(?:counter(?:\s+packets\s+\d+\s+bytes\s+\d+)?|log(?:\s+(?:prefix\s+""|level\s+\w+|flags\s+[\w ,]+?|group\s+\d+))*|iifname\s+!=\s+"")(?:\s+|$)`)
)

// parseNftInput parses `nft list ruleset`: every base chain hooked to input
// in the ip and inet tables. (An IPv6-only table leaves IPv4 open.) An empty
// rule set is a valid answer: nothing is filtered.
func parseNftInput(out string) inboundRules {
	var result inboundRules
	var table nftTableRules
	depth := 0
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		// "iifname != "lo"" keeps its meaning; every other string is blanked
		// so its text can't be read as rule syntax.
		bare := nftQuoted.ReplaceAllString(line, `""`)
		switch depth {
		case 0:
			table = newNftTable(bare)
		case 1:
			table.chain = ""
			if m := nftChain.FindStringSubmatch(bare); m != nil {
				table.chain = m[1]
			}
		default:
			table.addStatement(line, bare)
		}
		depth = max(0, depth+strings.Count(bare, "{")-strings.Count(bare, "}"))
		if depth == 0 {
			result = result.merge(table.evaluate())
			table = nftTableRules{}
		}
	}
	return result
}

// nftBaseChain is a chain hooked to input and whether its policy drops.
type nftBaseChain struct {
	name        string
	policyDrops bool
}

// nftTableRules is the table parseNftInput is reading. chain is the chain it
// is in, "" for something else (a set, a map).
type nftTableRules struct {
	inIPv4 bool
	chain  string
	chains fwChains
	bases  []nftBaseChain
}

// newNftTable starts the table that line opens, if it opens one.
func newNftTable(bare string) nftTableRules {
	t := nftTableRules{chains: fwChains{}}
	if m := nftTable.FindStringSubmatch(bare); m != nil {
		// "table filter {" without a family means ip.
		t.inIPv4 = m[1] == "ip" || m[1] == "inet" || m[1] == ""
	}
	return t
}

// addStatement adds one line of the current chain: its hook or a rule.
func (t *nftTableRules) addStatement(line, bare string) {
	switch {
	case t.chain == "" || bare == "}" || bare == "":
	case !strings.HasPrefix(bare, "type "):
		t.chains[t.chain] = append(t.chains[t.chain], parseNftRule(line, bare))
	case nftHook.MatchString(bare):
		m := nftPolicy.FindStringSubmatch(bare)
		t.bases = append(t.bases, nftBaseChain{t.chain, m != nil && m[1] == "drop"})
	}
}

// evaluate is what the table's input chains do; nothing for a table that
// doesn't cover IPv4.
func (t *nftTableRules) evaluate() inboundRules {
	var result inboundRules
	if !t.inIPv4 {
		return result
	}
	for _, b := range t.bases {
		result = result.merge(t.chains.evaluate(b.name, b.policyDrops))
	}
	return result
}

// parseNftRule parses one rule. bare is line with its strings blanked.
func parseNftRule(line, bare string) fwRule {
	rest := bare
	for {
		m := nftNeutral.FindString(rest)
		if m == "" {
			break
		}
		// Only "not the loopback interface" matches as good as everything.
		if strings.HasPrefix(m, "iifname") && !strings.Contains(line, `iifname != "lo"`) {
			break
		}
		rest = strings.TrimSpace(rest[len(m):])
	}
	if v, target, ok := nftVerdict(strings.Fields(rest)); ok {
		return fwRule{verdict: v, target: target, catchAll: true}
	}
	// A narrower rule: the verdict is its last statement.
	words := strings.Fields(rest)
	for i := range words {
		if v, target, ok := nftVerdict(words[i:]); ok {
			return fwRule{verdict: v, target: target}
		}
	}
	return fwRule{}
}

// nftVerdict reads the verdict statement words starts with.
func nftVerdict(words []string) (verdict, target string, ok bool) {
	if len(words) == 0 {
		return "", "", false
	}
	switch words[0] {
	case "accept":
		return ruleAccept, "", true
	case "drop", "reject":
		return ruleDrop, "", true
	case "return":
		return ruleReturn, "", true
	case "jump", "goto":
		if len(words) > 1 {
			return ruleJump, words[1], true
		}
	}
	return "", "", false
}
