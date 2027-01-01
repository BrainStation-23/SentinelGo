package security

// The Linux verdict for a port: ufw's or firewalld's own answer, checked
// against every iptables and nftables rule in force (#747, #748, #749). No
// OS suffix so it is tested everywhere; firewall_linux.go runs the commands.

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// linuxRules is the packet filter rules in force.
type linuxRules struct {
	set  ruleset
	host *ruleHost
	// unreadable: some of a family's rules couldn't be read, so nothing can
	// be said about its ports.
	unreadable map[int]bool
	// nftMissing: there is no nft command, so nftables rules, if there are
	// any, weren't seen. firewalld doesn't need the command to load its own.
	nftMissing bool
	// nftInUse: the kernel has nftables loaded, and not just for the
	// iptables commands.
	nftInUse bool

	filters map[int]bool // does anything filter a family's input; cached
	cache   map[reachKey]reach
}

// reachKey is what a port's reach depends on. class is the port's place
// between the ports the rules mention.
type reachKey struct {
	family int
	proto  string
	class  int
	dst    netip.Addr
}

// ruleSource runs the commands that list the rules. Each returns ok false
// when the tool isn't there or failed.
type ruleSource struct {
	run       func(name string, args ...string) (string, bool)
	installed func(name string) bool
	// legacyTables reports whether the kernel has legacy iptables tables.
	legacyTables func(family int) bool
	// nftLoaded reports whether the kernel has nftables loaded.
	nftLoaded func() bool
}

// readLinuxRules reads the rules of every packet filter: iptables and
// ip6tables with both backends, and nftables.
func readLinuxRules(src ruleSource, host *ruleHost) *linuxRules {
	r := &linuxRules{host: host, unreadable: map[int]bool{}, filters: map[int]bool{}, cache: map[reachKey]reach{}}
	copies := map[string]bool{} // nft tables that iptables-save gave
	failed := map[int]bool{}    // an iptables-save that should have worked didn't
	viaSave := map[int]bool{}   // some iptables-save worked
	loadsNft := false
	for _, f := range []int{4, 6} {
		saves := readIptablesSaves(src, &r.set, f)
		r.unreadable[f] = saves.legacyMissing
		failed[f], viaSave[f] = saves.failed, saves.read
		loadsNft = loadsNft || saves.loadsNft
		for _, t := range saves.nftTables {
			copies[nftFamilyName(f)+" "+t] = true
		}
	}
	nftRead := r.readNft(src, copies)
	r.nftMissing = !src.installed("nft")
	r.nftInUse = r.nftMissing && !loadsNft && src.nftLoaded()
	for _, f := range []int{4, 6} {
		if nftRead {
			continue // whatever iptables-nft holds is in there too
		}
		if src.installed("nft") || failed[f] || (!viaSave[f] && src.installed("iptables")) {
			r.unreadable[f] = true
		}
	}
	r.set.finish()
	return r
}

func nftFamilyName(family int) string {
	if family == 4 {
		return "ip"
	}
	return "ip6"
}

// readNft adds the nftables rules. An nft without JSON support is fine as
// long as there are no rules to read.
func (r *linuxRules) readNft(src ruleSource, copies map[string]bool) bool {
	if !src.installed("nft") {
		return false
	}
	skip := func(family, table string) bool { return copies[family+" "+table] }
	if out, ok := src.run("nft", "-j", "list", "ruleset"); ok && r.set.addNft(out, skip) {
		return true
	}
	out, ok := src.run("nft", "list", "ruleset")
	return ok && !strings.Contains(out, "table ")
}

// iptablesSaves is what the iptables-save commands of a family gave.
type iptablesSaves struct {
	read          bool
	failed        bool
	loadsNft      bool     // the iptables commands use nftables, or may do
	legacyMissing bool     // the kernel has legacy tables that couldn't be read
	nftTables     []string // tables that `nft list ruleset` shows too
}

// readIptablesSaves reads the default backend's rules, and the other one's
// where both may hold some.
func readIptablesSaves(src ruleSource, rs *ruleset, family int) iptablesSaves {
	prefix := "iptables"
	if family == 6 {
		prefix = "ip6tables"
	}
	var out iptablesSaves
	legacyRead := false
	read := func(cmd string) bool {
		text, ok := src.run(cmd)
		if !ok {
			return false
		}
		save, ok := rs.addIptablesSave(text, family)
		if !ok {
			return false
		}
		out.read = true
		// Without any table the output doesn't say which backend it is.
		out.loadsNft = out.loadsNft || save.nft || len(save.tables) == 0
		if save.nft {
			out.nftTables = save.tables
		} else {
			legacyRead = true
		}
		return true
	}
	if src.installed(prefix + "-save") {
		out.failed = !read(prefix + "-save")
	}
	if legacyRead && src.installed(prefix+"-nft-save") {
		read(prefix + "-nft-save")
	}
	if !legacyRead && src.legacyTables(family) {
		legacyRead = src.installed(prefix+"-legacy-save") && read(prefix+"-legacy-save")
		out.legacyMissing = !legacyRead
	}
	return out
}

// reach works out who can connect to a port, remembering the answer for
// ports no rule tells apart.
func (r *linuxRules) reach(p shared.ListeningPort, family int) reach {
	_, bound := listenerFamilies(p.Address, false)
	class, exact := slices.BinarySearch(r.set.edges, p.Port)
	if !exact {
		class--
	}
	key := reachKey{family, strings.ToLower(p.Protocol), class, bound}
	got, ok := r.cache[key]
	if !ok {
		got = r.set.reachPort(fwConn{family: family, proto: key.proto, port: p.Port, dst: bound, host: r.host})
		r.cache[key] = got
	}
	return got
}

func (r *linuxRules) filtersInput(family int) bool {
	v, ok := r.filters[family]
	if !ok {
		v = r.set.filtersInput(family)
		r.filters[family] = v
	}
	return v
}

// check is the familyCheck for the rules in force. manager is ufw's or
// firewalld's own answer, nil when neither is on.
//
// The rules include the ones the manager loaded, so what they say for
// certain counts: they also have the rules added beside it. Where some can't
// be evaluated, the manager's answer stands. Connections that Docker or
// another NAT rule sends to a container never meet the manager's rules for
// this host, so for those only the forwarding rules count.
func (r *linuxRules) check(manager familyCheck) familyCheck {
	return func(p shared.ListeningPort, family int) firewallResult {
		got := r.reach(p, family)
		if r.unreadable[family] {
			return unreadableResult(p, family, manager, got.redirected)
		}
		direct := r.directResult(got.local.result(family), p, family, manager)
		if !got.redirected {
			return direct
		}
		forwarded := got.forwarded.result(family)
		if !got.direct {
			return forwarded
		}
		return worseResult(forwarded, direct)
	}
}

// directResult is the verdict for connections to this host itself. seen is
// what the rules that were read say.
func (r *linuxRules) directResult(seen firewallResult, p shared.ListeningPort, family int, manager familyCheck) firewallResult {
	switch {
	case manager != nil:
		if seen.verdict == firewallUnknown || (seen.verdict != firewallBlocked && r.managerUnseen()) {
			return manager(p, family)
		}
	case seen.scope.kind != remoteAny || r.filtersInput(family):
	case r.nftInUse:
		return unknownResult(reasonUnreadable)
	default:
		return firewallResult{verdict: firewallDisabled}
	}
	return seen
}

// managerUnseen reports whether the rules of a manager that is on are missing
// from what was read: firewalld's are in nftables, which only the nft command
// shows. Where a manager uses iptables, its chains are there.
func (r *linuxRules) managerUnseen() bool {
	return r.nftMissing && !slices.ContainsFunc(r.set.bases, func(b baseChain) bool {
		for name := range b.table.chains {
			if name == "INPUT_ZONES" || strings.HasPrefix(name, "ufw-") || strings.HasPrefix(name, "ufw6-") {
				return true
			}
		}
		return false
	})
}

// unreadableResult is the verdict without the rules: the manager's, except
// that a port that is redirected, or held by Docker's proxy, may be published
// around the manager.
func unreadableResult(p shared.ListeningPort, family int, manager familyCheck, redirected bool) firewallResult {
	if manager != nil {
		if m := manager(p, family); m.verdict != firewallBlocked || (!redirected && p.ProcessName != "docker-proxy") {
			return m
		}
	}
	return unknownResult(reasonUnreadable)
}

// withPublished marks the ports Docker publishes, and adds published ports
// that no socket listens on (Docker without its userland proxy, Podman).
func (r *linuxRules) withPublished(ports []shared.ListeningPort) []shared.ListeningPort {
	if r == nil {
		return ports
	}
	out := slices.Clone(ports)
	v6Only := v4WildcardPorts(ports)
	for _, pub := range r.set.publishedPorts(r.host) {
		family := addrFamily(pub.addr)
		held := false
		for i := range ports {
			p := &out[i]
			if p.Port != pub.port || !strings.EqualFold(p.Protocol, pub.proto) || !socketCovers(*p, pub.addr, v6Only(*p)) {
				continue
			}
			held = true
			if pub.docker {
				p.PublishedBy = publishedByDocker
			}
		}
		if held {
			continue
		}
		p := shared.ListeningPort{Protocol: pub.proto, Port: pub.port, Address: pub.addr.String(), V6Only: family == 6}
		if pub.docker {
			p.PublishedBy = publishedByDocker
		}
		out = append(out, p)
	}
	return out
}

const publishedByDocker = "docker"

// socketCovers reports whether a socket listens on a published address.
func socketCovers(p shared.ListeningPort, addr netip.Addr, v6Only bool) bool {
	families, bound := listenerFamilies(p.Address, v6Only)
	if !slices.Contains(families, addrFamily(addr)) {
		return false
	}
	return !bound.IsValid() || bound == addr
}

// containerBridge matches the bridges that connect this host's containers
// and virtual machines: only they are behind it.
var containerBridge = regexp.MustCompile(`^(docker\d+|docker_gwbridge|br-[0-9a-f]{12}|podman\d+|cni\d+|cni-podman\d+|virbr\d+|lxcbr\d+|lxdbr\d+|incusbr\d+)$`)

// hostRoute is a subnet an interface is on.
type hostRoute struct {
	prefix netip.Prefix
	iface  string
}

// newRuleHost describes the host to the evaluator.
func newRuleHost(ifaces []netInterface) *ruleHost {
	h := &ruleHost{}
	var routes []hostRoute
	for _, iface := range ifaces {
		if !iface.up || iface.loopback {
			continue
		}
		var nets addrSet
		for _, p := range iface.prefixes() {
			h.locals = append(h.locals, p.Addr())
			routes = append(routes, hostRoute{p.Masked(), iface.name})
			nets = nets.union(newAddrSet(prefixRange(p)))
		}
		a := ruleArrival{iface: iface.name}
		if containerBridge.MatchString(iface.name) {
			if a.sources = nets; nets == nil {
				continue
			}
		}
		h.arrivals = append(h.arrivals, a)
	}
	h.routeOut = func(to netip.Addr) string { return longestRoute(routes, to) }
	return h
}

// longestRoute names the interface on the smallest subnet that has to, "" if
// none does.
func longestRoute(routes []hostRoute, to netip.Addr) string {
	best := hostRoute{}
	for _, r := range routes {
		if r.prefix.Contains(to) && (best.iface == "" || r.prefix.Bits() > best.prefix.Bits()) {
			best = r
		}
	}
	return best.iface
}
