package security

// Windows firewall reachability (#221). No OS suffix so it is tested
// everywhere; firewall_windows.go reads the data.

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// winFirewall is the inbound firewall state read from the ActiveStore, the
// policy in force: local rules merged with Group Policy.
type winFirewall struct {
	Rules      []winFwRule            `json:"rules"` // enabled inbound rules
	Ports      []winFwPortFilter      `json:"ports"`
	Apps       []winFwAppFilter       `json:"apps"`
	Addrs      []winFwAddrFilter      `json:"addrs"`
	Services   []winFwServiceFilter   `json:"services"`
	Ifaces     []winFwIfaceFilter     `json:"ifaces"`
	IfaceTypes []winFwIfaceTypeFilter `json:"iface_types"`
	Profiles   []winFwProfile         `json:"profiles"`
	Networks   []winFwNetwork         `json:"networks"`
	// Security holds the limits of the rules that have any: most don't.
	Security []winFwSecurityFilter `json:"security"`
	// Products are the firewalls of other vendors registered with Windows
	// Security Center.
	Products []winFwProduct `json:"products"`
	// Hosted lists the running Windows services and the process hosting
	// each, to match rules limited to a service. Empty when it can't be read.
	Hosted []winHostedService `json:"hosted"`

	// unprofiled are the connected interfaces Windows lists no network for.
	unprofiled []winFwNetwork
	// rpcPorts are the TCP ports registered with the RPC endpoint mapper,
	// and rpcPIDs the processes listening on them. nil when not known.
	rpcPorts map[uint16]bool
	rpcPIDs  map[int32]bool
}

type winFwRule struct {
	ID      string `json:"id"`
	Action  string `json:"action"`  // "Allow" or "Block"
	Profile int    `json:"profile"` // flags: Domain 1, Private 2, Public 4; 0 = any
	// Dynamic: the remote addresses come from a dynamic keyword, such as a
	// domain name, which the address filter doesn't show.
	Dynamic bool `json:"dynamic"`
	// Package is the family name of the app package the rule is for, or
	// empty. Windows before this property has it in the rule's name only.
	Package string `json:"package"`
}

// winFwSecurityFilter is who a rule is limited to.
type winFwSecurityFilter struct {
	ID            string `json:"id"`
	Authenticated bool   `json:"authenticated"`  // only IPsec-authenticated connections
	Override      bool   `json:"override"`       // an allow that wins over block rules
	LocalUser     string `json:"local_user"`     // "Any" or the accounts of the listening process
	RemoteUser    string `json:"remote_user"`    // "Any" or accounts
	RemoteMachine string `json:"remote_machine"` // "Any" or computer accounts
}

// limitsRemote reports whether only some users or computers are let in.
func (f winFwSecurityFilter) limitsRemote() bool {
	return f.Authenticated || !winAddrIsAny(f.RemoteUser) || !winAddrIsAny(f.RemoteMachine)
}

// winFwProduct is a firewall product in Security Center.
type winFwProduct struct {
	Name  string `json:"name"`
	State int    `json:"state"` // productState
}

// active reports whether the product is on: 1 in the state's fourth hex
// digit.
func (p winFwProduct) active() bool { return p.State>>12&0xf == 1 }

type winFwPortFilter struct {
	ID        string `json:"id"`
	Protocol  string `json:"protocol"`   // "TCP", "UDP", "Any" or a protocol number
	LocalPort string `json:"local_port"` // comma-separated: "Any", "445", "5900-5906", "RPC", …
}

type winFwAppFilter struct {
	ID      string `json:"id"`
	Program string `json:"program"` // "Any", "System" or a path
	Package string `json:"package"` // the app container the rule is for, or empty
}

// winFwAddrFilter holds comma-separated address lists: "Any", addresses,
// subnets ("10.0.0.0/24", "10.0.0.0/255.255.255.0"), ranges
// ("10.0.0.1-10.0.0.9") or keywords ("LocalSubnet", "Internet", …).
type winFwAddrFilter struct {
	ID            string `json:"id"`
	LocalAddress  string `json:"local_address"`
	RemoteAddress string `json:"remote_address"`
}

// winFwServiceFilter limits a rule to one Windows service ("Any" for none).
type winFwServiceFilter struct {
	ID      string `json:"id"`
	Service string `json:"service"`
}

// winFwIfaceFilter limits a rule to interfaces by alias: comma-separated,
// or "Any".
type winFwIfaceFilter struct {
	ID        string `json:"id"`
	Interface string `json:"interface"`
}

// winFwIfaceTypeFilter limits a rule to interface types: "Any", or
// comma-separated "Wired", "Wireless", "RemoteAccess".
type winFwIfaceTypeFilter struct {
	ID            string `json:"id"`
	InterfaceType string `json:"interface_type"`
}

// winHostedService is a running service and the PID of its host process.
type winHostedService struct {
	Name string `json:"name"`
	PID  int    `json:"pid"`
}

type winFwProfile struct {
	Name           string `json:"name"` // "Domain", "Private" or "Public"
	Enabled        bool   `json:"enabled"`
	DefaultInbound string `json:"default_inbound"` // "Block", "Allow" or "NotConfigured" (= Block)
	// BlockAllInbound is "block all incoming connections, including those
	// in the list of allowed apps" (AllowInboundRules False): allow rules
	// are ignored.
	BlockAllInbound bool `json:"block_all_inbound"`
}

type winFwNetwork struct {
	Interface string `json:"interface"`
	Index     int    `json:"index"`    // InterfaceIndex, as net.Interface.Index
	Category  string `json:"category"` // "Public", "Private" or "DomainAuthenticated"
	Media     string `json:"media"`    // the adapter's PhysicalMediaType, e.g. "802.3", "Native 802.11"
}

// interfaceType maps the network's adapter media to a rule's interface
// type, or "" when it can't be told.
func (n winFwNetwork) interfaceType() string {
	m := strings.ToLower(n.Media)
	switch {
	case strings.Contains(m, "802.11") || strings.Contains(m, "wireless"):
		return "Wireless"
	case strings.Contains(m, "802.3"):
		return "Wired"
	}
	return ""
}

// winProfiles are the firewall profiles in flag order.
var winProfiles = []struct {
	name string
	bit  int
}{{"Domain", 1}, {"Private", 2}, {"Public", 4}}

// parseWinFirewall decodes the probe's JSON. ok is false when it can't be
// used: no output, bad JSON, or no profile states.
func parseWinFirewall(out string) (fw winFirewall, ok bool) {
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &fw) != nil || len(fw.Profiles) == 0 {
		return winFirewall{}, false
	}
	return fw, true
}

// resolveWindowsFirewallProfiles returns the profile states to report. The
// netsh read (netsh) is used when it worked; when it failed or found nothing,
// the PowerShell probe's profile states (fw, when fwOK) stand in, so a failed
// netsh call no longer leaves the firewall state unknown or looking off.
func resolveWindowsFirewallProfiles(netsh []shared.FirewallProfile, fw winFirewall, fwOK bool) []shared.FirewallProfile {
	if len(netsh) > 0 || !fwOK {
		return netsh
	}
	out := make([]shared.FirewallProfile, 0, len(fw.Profiles))
	for _, p := range fw.Profiles {
		out = append(out, shared.FirewallProfile{Name: p.Name, Enabled: p.Enabled})
	}
	return out
}

// winProfileName maps a network category to the firewall profile it uses.
func winProfileName(category string) string {
	if strings.EqualFold(category, "DomainAuthenticated") {
		return "Domain"
	}
	for _, p := range winProfiles {
		if strings.EqualFold(category, p.name) {
			return p.name
		}
	}
	return ""
}

// networkProfiles lists the firewall profile in force on each connected
// network.
func (fw winFirewall) networkProfiles() []shared.NetworkFirewallProfile {
	var out []shared.NetworkFirewallProfile
	for _, n := range fw.Networks {
		if p := winProfileName(n.Category); p != "" {
			out = append(out, shared.NetworkFirewallProfile{Interface: n.Interface, Profile: p})
		}
	}
	return out
}

// activeProfiles returns the profiles of the connected networks. With none
// connected every profile is checked, so a device that's offline right now is
// rated on what it would expose on any network.
func (fw winFirewall) activeProfiles() []string {
	active := map[string]bool{}
	for _, n := range fw.Networks {
		if p := winProfileName(n.Category); p != "" {
			active[p] = true
		}
	}
	var out []string
	for _, p := range winProfiles {
		if len(active) == 0 || active[p.name] {
			out = append(out, p.name)
		}
	}
	return out
}

// interfaceIndexFunc returns the index of the network interface that holds
// addr; ok is false when no interface does.
type interfaceIndexFunc func(addr netip.Addr) (index int, ok bool)

// winFwIndex is a winFirewall indexed for checking sockets.
type winFwIndex struct {
	rules      []winFwRule
	ports      map[string]winFwPortFilter
	apps       map[string]winFwAppFilter
	addrs      map[string]winFwAddrFilter
	services   map[string]string
	ifaces     map[string]string
	ifaceTypes map[string]string
	hosted     map[int][]string // PID → the services it hosts
	profiles   map[string]winFwProfile
	active     []string             // profiles of the connected networks
	networks   []winFwNetwork       // connected networks with a known profile
	byIndex    map[int]winFwNetwork // interface index → its network
	security   map[string]winFwSecurityFilter
	otherOn    bool // another vendor's firewall is active
	rpcPorts   map[uint16]bool
	rpcPIDs    map[int32]bool
	ifaceIndex interfaceIndexFunc
}

// checker returns the firewallCheck for this state. A socket bound to one
// interface's address is checked against that network's profile only; a
// wildcard socket against every connected one. Windows applies the Public
// profile to an interface it has no network for. ifaceIndex may be nil.
//
// Every rule has a port, program, address, service, interface and
// interface-type filter. If the probe returned a rule without one, the
// policy is incomplete and every verdict is unknown: a missing filter must
// not be read as "any".
func (fw winFirewall) checker(ifaceIndex interfaceIndexFunc) firewallCheck {
	ix, complete := fw.index(ifaceIndex)
	if !complete {
		return unknownCheck(reasonUnreadable)
	}
	return byFamily(nil, ix.check)
}

func (fw winFirewall) index(ifaceIndex interfaceIndexFunc) (winFwIndex, bool) {
	ix := winFwIndex{
		rules:      fw.Rules,
		ports:      make(map[string]winFwPortFilter, len(fw.Ports)),
		apps:       make(map[string]winFwAppFilter, len(fw.Apps)),
		addrs:      make(map[string]winFwAddrFilter, len(fw.Addrs)),
		services:   make(map[string]string, len(fw.Services)),
		ifaces:     make(map[string]string, len(fw.Ifaces)),
		ifaceTypes: make(map[string]string, len(fw.IfaceTypes)),
		hosted:     map[int][]string{},
		profiles:   make(map[string]winFwProfile, len(fw.Profiles)),
		active:     fw.activeProfiles(),
		byIndex:    map[int]winFwNetwork{},
		security:   make(map[string]winFwSecurityFilter, len(fw.Security)),
		otherOn:    slices.ContainsFunc(fw.Products, winFwProduct.active),
		rpcPorts:   fw.rpcPorts,
		rpcPIDs:    fw.rpcPIDs,
		ifaceIndex: ifaceIndex,
	}
	for _, f := range fw.Security {
		ix.security[f.ID] = f
	}
	for _, f := range fw.Services {
		ix.services[f.ID] = f.Service
	}
	for _, f := range fw.Ifaces {
		ix.ifaces[f.ID] = f.Interface
	}
	for _, f := range fw.IfaceTypes {
		ix.ifaceTypes[f.ID] = f.InterfaceType
	}
	for _, h := range fw.Hosted {
		if h.PID > 0 {
			ix.hosted[h.PID] = append(ix.hosted[h.PID], h.Name)
		}
	}
	for _, f := range fw.Ports {
		ix.ports[f.ID] = f
	}
	for _, f := range fw.Apps {
		ix.apps[f.ID] = f
	}
	for _, f := range fw.Addrs {
		ix.addrs[f.ID] = f
	}
	for _, p := range fw.Profiles {
		ix.profiles[p.Name] = p
	}
	for _, n := range fw.Networks {
		if winProfileName(n.Category) == "" {
			continue
		}
		ix.networks = append(ix.networks, n)
		if n.Index > 0 {
			ix.byIndex[n.Index] = n
		}
	}
	if len(ix.networks) > 0 {
		for _, n := range fw.unprofiled {
			n.Category = "Public"
			ix.networks = append(ix.networks, n)
			ix.byIndex[n.Index] = n
		}
		ix.active = nil
		for _, n := range ix.networks {
			ix.active = appendUnique(ix.active, winProfileName(n.Category))
		}
	}
	for _, r := range fw.Rules {
		_, hasPort := ix.ports[r.ID]
		_, hasApp := ix.apps[r.ID]
		_, hasAddr := ix.addrs[r.ID]
		_, hasSvc := ix.services[r.ID]
		_, hasIface := ix.ifaces[r.ID]
		_, hasType := ix.ifaceTypes[r.ID]
		if !hasPort || !hasApp || !hasAddr || !hasSvc || !hasIface || !hasType {
			return winFwIndex{}, false
		}
	}
	return ix, true
}

// winArrival is a way connections reach a socket: through a firewall
// profile, on a connected network when known.
type winArrival struct {
	profile string
	network *winFwNetwork // nil when the network can't be told
}

// check rates one socket for one address family: disabled when a governing
// profile has the firewall off, allowed when one lets connections in, unknown
// when one may, blocked otherwise. The scope is whom the allow rules (or a
// default inbound Allow) let in, and via the networks they let them in on.
func (ix winFwIndex) check(p shared.ListeningPort, family int) firewallResult {
	var reachable []string
	var scope remoteScope
	var via ifaceSet
	disabled, maybe := false, false
	for _, a := range ix.socketArrivals(p.Address) {
		prof, known := ix.profiles[a.profile]
		switch {
		case !known:
			return unknownResult(reasonUnreadable)
		case !prof.Enabled:
			disabled = true
			reachable = appendUnique(reachable, a.profile)
			via.add(a.iface())
		default:
			got := ix.allows(prof, a.network, p, family)
			maybe = maybe || got.maybe
			if got.scope.kind != "" {
				reachable = appendUnique(reachable, a.profile)
				scope.merge(got.scope)
				via.add(a.iface())
			}
		}
	}
	switch {
	case disabled && ix.otherOn:
		return unknownResult(reasonThirdParty)
	case disabled:
		return firewallResult{verdict: firewallDisabled, profiles: reachable, via: via}
	case len(reachable) > 0:
		return firewallResult{verdict: firewallAllowed, profiles: reachable, scope: scope, via: via}
	case maybe:
		return unknownResult(reasonUnsupportedRule)
	default:
		return firewallResult{verdict: firewallBlocked}
	}
}

// iface returns the arrival's interface, or "" (every one) when unknown.
func (a winArrival) iface() string {
	if a.network == nil {
		return ""
	}
	return a.network.Interface
}

// socketArrivals returns how connections reach a socket bound to addr. A
// socket on one interface's address is reached through that interface's
// network. A wildcard socket is reached through every connected network,
// each judged on its own, since rules can be limited to an interface. With
// no network known, every active profile governs it.
func (ix winFwIndex) socketArrivals(addr string) []winArrival {
	if ix.ifaceIndex != nil && bindScope(addr) == scopeInterface {
		if a := winBoundAddr(addr); a.IsValid() {
			if idx, ok := ix.ifaceIndex(a); ok {
				if n, known := ix.byIndex[idx]; known {
					return []winArrival{{profile: winProfileName(n.Category), network: &n}}
				}
			}
		}
	} else if bindScope(addr) != scopeInterface && len(ix.networks) > 0 {
		out := make([]winArrival, 0, len(ix.networks))
		for i := range ix.networks {
			out = append(out, winArrival{profile: winProfileName(ix.networks[i].Category), network: &ix.networks[i]})
		}
		return out
	}
	out := make([]winArrival, 0, len(ix.active))
	for _, name := range ix.active {
		out = append(out, winArrival{profile: name})
	}
	return out
}

// winLetIn is what a profile's rules do with connections to a socket.
type winLetIn struct {
	scope remoteScope // whom they let in; its kind is "" for nobody
	// maybe: a rule that can't be fully evaluated may let connections in.
	maybe bool
}

// add counts an allow rule that matched.
func (l *winLetIn) add(m winRuleMatch) {
	if m.unsure {
		l.maybe = true
		return
	}
	l.scope.merge(m.scope)
}

// winProfileBit is a profile's flag in a rule's profile mask.
func winProfileBit(name string) int {
	for _, p := range winProfiles {
		if p.name == name {
			return p.bit
		}
	}
	return 0
}

// inProfile reports whether a rule applies in a profile; a rule that names
// none of them applies in all.
func (r winFwRule) inProfile(bit int) bool {
	mask := r.Profile & 7
	return mask == 0 || mask&bit != 0
}

// allows works out whom a profile lets in to p over one address family,
// arriving on network (nil when unknown). A block rule wins over any allow
// rule, except one that overrides block rules, but only when it covers every
// connection to the socket: from any remote address, to the socket's
// address, for its program and service, on this interface. A narrower block
// leaves the other connections to the allow rules. With no matching rule the
// profile's default inbound action decides; allow rules don't count when the
// profile blocks all incoming connections.
func (ix winFwIndex) allows(prof winFwProfile, network *winFwNetwork, p shared.ListeningPort, family int) winLetIn {
	bit := winProfileBit(prof.Name)
	var out, override winLetIn
	blocked := false
	if strings.EqualFold(prof.DefaultInbound, "Allow") {
		out.scope.widen(remoteAny)
	}
	for _, r := range ix.rules {
		if !r.inProfile(bit) {
			continue
		}
		m, ok := ix.match(r, network, p, family)
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(r.Action, "Block"):
			blocked = blocked || m.everyone
		case strings.EqualFold(r.Action, "Allow") && !prof.BlockAllInbound:
			to := &out
			if ix.security[r.ID].Override {
				to = &override
			}
			to.add(m)
		}
	}
	if blocked {
		return override
	}
	out.scope.merge(override.scope)
	out.maybe = out.maybe || override.maybe
	return out
}

// winRuleMatch is how a rule applies to connections to a socket.
type winRuleMatch struct {
	// everyone: it certainly covers every connection, as a block must.
	everyone bool
	// unsure: whether it covers the socket at all can't be told, for more
	// reasons than an unknown process or network.
	unsure bool
	scope  remoteScope // the remote addresses it's for
}

// match applies a rule's filters to a socket; ok is false when the rule
// isn't for it. Where the process or the network isn't known, a rule limited
// to one is taken to match, an over-report, but never as a block.
func (ix winFwIndex) match(r winFwRule, network *winFwNetwork, p shared.ListeningPort, family int) (m winRuleMatch, ok bool) {
	port := ix.matchPort(ix.ports[r.ID], p)
	onIface, ifaceCertain := winRuleOnInterface(ix.ifaces[r.ID], ix.ifaceTypes[r.ID], network)
	forService, serviceCertain := ix.ruleForService(ix.services[r.ID], p)
	app, sec, addr := ix.apps[r.ID], ix.security[r.ID], ix.addrs[r.ID]
	program := winMatchProgram(app.Program, p)
	pkg := winMatchPackage(app.Package, r.packageFamily(), p)
	if port == winNo || !onIface || !forService || program == winNo || pkg == winNo {
		return m, false
	}
	local, localOK := winSpecForFamily(addr.LocalAddress, family)
	remote, remoteOK := winSpecForFamily(addr.RemoteAddress, family)
	bound := winBoundAddr(p.Address)
	if !localOK || !remoteOK || !winLocalReaches(local, bound) {
		return m, false
	}
	limited := sec.limitsRemote() || r.Dynamic
	m.unsure = port == winMaybe || pkg == winMaybe || !winAddrIsAny(sec.LocalUser)
	m.scope = winRemoteScope(remote, family)
	m.everyone = !m.unsure && !limited && ifaceCertain && serviceCertain && program == winYes &&
		m.scope.kind == remoteAny && !winHasInternetKeyword(remote) && winLocalCoversAll(local, bound)
	if limited && m.scope.kind == remoteAny {
		m.scope = remoteScope{} // some of them, and which isn't known
		m.scope.widen(remoteUnknown)
	}
	return m, true
}

// winRuleOnInterface reports whether a rule's interface and interface-type
// filters let it apply on network. When the network or its type can't be
// told, a limited rule is assumed to apply (an over-report) but not for
// certain, so it can't count as a block covering every connection.
func winRuleOnInterface(aliases, types string, network *winFwNetwork) (applies, certain bool) {
	certain = true
	if !winAddrIsAny(aliases) {
		if network == nil {
			certain = false
		} else if !winListHas(aliases, network.Interface) {
			return false, true
		}
	}
	if !winAddrIsAny(types) {
		t := ""
		if network != nil {
			t = network.interfaceType()
		}
		if t == "" {
			certain = false
		} else if !winListHas(types, t) {
			return false, true
		}
	}
	return true, certain
}

// winListHas reports whether a comma-separated list holds item, ignoring case.
func winListHas(list, item string) bool {
	for _, x := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(x), item) {
			return true
		}
	}
	return false
}

// ruleForService reports whether a rule's service filter covers the
// listening process: "Any", or a service the process hosts. When the
// process's services can't be told (no PID, or the service list couldn't be
// read) the rule is assumed to match, an over-report, but not for certain.
func (ix winFwIndex) ruleForService(service string, p shared.ListeningPort) (match, certain bool) {
	if winAddrIsAny(service) {
		return true, true
	}
	if p.ProcessID <= 0 || len(ix.hosted) == 0 {
		return true, false
	}
	service = strings.ToLower(strings.TrimSpace(service))
	for _, name := range ix.hosted[int(p.ProcessID)] {
		// "*" is every service. A per-user service runs as "Name_1a2b3".
		rest, same := strings.CutPrefix(strings.ToLower(name), service)
		if service == "*" || (same && (rest == "" || strings.HasPrefix(rest, "_"))) {
			return true, true
		}
	}
	return false, true
}

// winSpecForFamily returns the part of an address filter that can apply to
// an address family. ok is false when none of it can.
func winSpecForFamily(spec string, family int) (out string, ok bool) {
	if winAddrIsAny(spec) {
		return spec, true
	}
	var items []string
	for _, item := range strings.Split(spec, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		f := 0
		if r, isAddr := parseAddrRange(item); isAddr {
			f = addrFamily(r.lo)
		} else if strings.HasSuffix(item, "4") { // LocalSubnet4
			f = 4
		} else if strings.HasSuffix(item, "6") {
			f = 6
		}
		if f == 0 || f == family {
			items = append(items, item)
		}
	}
	return strings.Join(items, ","), len(items) > 0
}

// winHasInternetKeyword reports whether a filter names the internet, which
// leaves the local networks out.
func winHasInternetKeyword(spec string) bool { return winListHas(spec, "Internet") }

// winRemoteScope maps an allow rule's remote address filter to whom it lets
// in, the widest of its items: "Any" and "Internet" let in any address,
// "LocalSubnet" the local subnets, and everything else (addresses, ranges,
// "Intranet", "DefaultGateway", "DNS", "DHCP", "WINS", …) only those.
func winRemoteScope(spec string, family int) remoteScope {
	var s remoteScope
	if winAddrIsAny(spec) {
		s.widen(remoteAny)
		return s
	}
	var addrs addrSet
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		switch strings.ToLower(item) {
		case "", "any", "internet":
			s.widen(remoteAny)
		case "localsubnet", "localsubnet4", "localsubnet6":
			s.widen(remoteLocalSubnet)
		default:
			s.widen(remoteSpecific, item)
			if r, ok := parseAddrRange(item); ok {
				addrs = addrs.union(newAddrSet(r))
			}
		}
	}
	// Ranges that together cover (nearly) every address.
	if len(addrs) > 0 && addrs.scope(family).kind == remoteAny {
		s.widen(remoteAny)
	}
	return s
}

// winBoundAddr returns the address a socket is bound to, or the zero Addr
// for a wildcard socket or one whose address can't be parsed.
func winBoundAddr(addr string) netip.Addr {
	if bindScope(addr) != scopeInterface {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]"))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

// winAddrIsAny reports whether an address filter is "Any".
func winAddrIsAny(spec string) bool {
	spec = strings.TrimSpace(spec)
	return spec == "" || strings.EqualFold(spec, "Any")
}

// winLocalReaches reports whether an allow rule's local addresses can let
// connections reach the socket: a wildcard socket takes connections to any
// of the host's addresses, and a filter that can't be evaluated is assumed
// to reach it.
func winLocalReaches(spec string, bound netip.Addr) bool {
	if winAddrIsAny(spec) || !bound.IsValid() {
		return true
	}
	match, known := winAddrMatches(spec, bound)
	return match || !known
}

// winLocalCoversAll reports whether a block rule's local addresses cover
// every connection to the socket. A wildcard socket also takes connections
// to addresses the rule doesn't name.
func winLocalCoversAll(spec string, bound netip.Addr) bool {
	if winAddrIsAny(spec) {
		return true
	}
	if !bound.IsValid() {
		return false
	}
	match, _ := winAddrMatches(spec, bound)
	return match
}

// winAddrMatches reports whether a comma-separated address filter includes
// a. known is false when it doesn't and an item (a keyword such as
// "LocalSubnet") couldn't be evaluated.
func winAddrMatches(spec string, a netip.Addr) (match, known bool) {
	known = true
	for _, item := range strings.Split(spec, ",") {
		m, ok := winAddrItemMatches(strings.TrimSpace(item), a)
		switch {
		case !ok:
			known = false
		case m:
			return true, true
		}
	}
	return false, known
}

// winAddrItemMatches matches one item of an address filter: "Any", an
// address, a subnet in CIDR or mask form, or a range. ok is false for
// anything else.
func winAddrItemMatches(item string, a netip.Addr) (match, ok bool) {
	if strings.EqualFold(item, "Any") {
		return true, true
	}
	if x, err := netip.ParseAddr(item); err == nil {
		return x.Unmap() == a, true
	}
	if lo, hi, isRange := strings.Cut(item, "-"); isRange {
		l, err1 := netip.ParseAddr(strings.TrimSpace(lo))
		h, err2 := netip.ParseAddr(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil {
			return false, false
		}
		l, h = l.Unmap(), h.Unmap()
		return l.BitLen() == a.BitLen() && l.Compare(a) <= 0 && a.Compare(h) <= 0, true
	}
	if p, err := netip.ParsePrefix(item); err == nil {
		return p.Masked().Contains(a), true
	}
	if ip, mask, isMask := strings.Cut(item, "/"); isMask {
		x, err1 := netip.ParseAddr(ip)
		m, err2 := netip.ParseAddr(mask)
		if err1 != nil || err2 != nil || !x.Is4() || !m.Is4() {
			return false, false
		}
		ones, bits := net.IPMask(m.AsSlice()).Size()
		if bits == 0 {
			return false, false
		}
		return netip.PrefixFrom(x, ones).Masked().Contains(a), true
	}
	return false, false
}

// winMatch is whether a filter covers a socket.
type winMatch int

const (
	winNo winMatch = iota
	winMaybe
	winYes
)

// matchPort applies a rule's protocol and local port filter. A rule without
// a port filter covers every port.
func (ix winFwIndex) matchPort(f winFwPortFilter, p shared.ListeningPort) winMatch {
	proto := strings.ToLower(p.Protocol)
	switch strings.ToUpper(strings.TrimSpace(f.Protocol)) {
	case "", "ANY":
	case "TCP", "6":
		if proto != "tcp" {
			return winNo
		}
	case "UDP", "17":
		if proto != "udp" {
			return winNo
		}
	default: // ICMP and other protocols have no ports
		return winNo
	}
	if winAddrIsAny(f.LocalPort) {
		return winYes
	}
	best := winNo
	for _, item := range strings.Split(f.LocalPort, ",") {
		best = max(best, ix.matchPortItem(strings.TrimSpace(item), proto, p))
	}
	return best
}

// matchPortItem matches one port, range or keyword. Windows works the
// keywords out while it runs, so a keyword is only "no" when it can't mean
// the port.
func (ix winFwIndex) matchPortItem(item, proto string, p shared.ListeningPort) winMatch {
	is := func(yes bool) winMatch {
		if yes {
			return winYes
		}
		return winNo
	}
	if item == "" {
		return winNo
	}
	if item[0] >= '0' && item[0] <= '9' {
		lo, hi, ok := parsePortRange(item, "-")
		if !ok {
			return winMaybe
		}
		return is(p.Port >= lo && p.Port <= hi)
	}
	switch strings.ToLower(item) {
	case "any":
		return winYes
	case "rpcepmap":
		return is(proto == "tcp" && p.Port == 135)
	case "mdns":
		return is(proto == "udp" && p.Port == 5353)
	case "iphttpsin", "iphttps":
		if proto == "tcp" && p.Port == 443 {
			return winMaybe
		}
		return winNo
	case "teredo":
		return winMaybeIf(proto == "udp" && p.Port >= firstUserPort)
	case "rpc":
		return ix.matchRPC(proto, p)
	}
	return winMaybe // Ply2Disc and any other
}

// firstUserPort is the first port that isn't reserved for a well-known
// service. Windows hands out dynamic ports above it.
const firstUserPort = 1024

func winMaybeIf(may bool) winMatch {
	if may {
		return winMaybe
	}
	return winNo
}

// matchRPC matches the dynamic ports of RPC servers: the ones registered
// with the endpoint mapper. Another port of a process that has one may be an
// RPC port it didn't register.
func (ix winFwIndex) matchRPC(proto string, p shared.ListeningPort) winMatch {
	switch {
	case proto != "tcp" || p.Port < firstUserPort:
		return winNo
	case ix.rpcPorts[p.Port]:
		return winYes
	case ix.rpcPorts == nil:
		return winMaybe
	}
	return winMaybeIf(p.ProcessID <= 0 || ix.rpcPIDs[p.ProcessID])
}

// winMatchProgram applies a rule's program filter to the listening process,
// by its full path when that's known. With only its name, another program of
// the same name can't be told apart, so a match isn't certain.
func winMatchProgram(program string, p shared.ListeningPort) winMatch {
	program = strings.TrimSpace(program)
	if winAddrIsAny(program) {
		return winYes
	}
	if strings.EqualFold(program, "System") {
		if p.ProcessName == "" {
			return winMaybe
		}
		if strings.EqualFold(p.ProcessName, "System") {
			return winYes
		}
		return winNo
	}
	if want, ok := winExpandPath(program); ok && p.ProcessPath != "" {
		if want == winCleanPath(p.ProcessPath) || winSameFile(want, p.ProcessPath) {
			return winYes
		}
		return winNo
	}
	name := program[strings.LastIndexAny(program, `\/`)+1:]
	if p.ProcessName == "" || strings.EqualFold(name, p.ProcessName) || strings.Contains(name, "~") {
		return winMaybe
	}
	return winNo
}

// winSameFile reports whether two paths lead to one file, such as through a
// junction. Swapped in tests.
var winSameFile = func(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// winExpandPath resolves the variables in a rule's program path. ok is false
// for one that depends on the user, or a short (8.3) name.
func winExpandPath(path string) (string, bool) {
	for strings.Contains(path, "%") {
		before, rest, _ := strings.Cut(path, "%")
		name, after, closed := strings.Cut(rest, "%")
		value := winGetenv(strings.ToUpper(name))
		if !closed || value == "" || strings.Contains(value, "%") {
			return "", false
		}
		path = before + value + after
	}
	return winCleanPath(path), !strings.Contains(path, "~")
}

// winGetenv returns a variable that is the same for every user. Others, such
// as %LOCALAPPDATA%, have the agent's own value here.
func winGetenv(name string) string {
	switch name {
	case "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA",
		"ALLUSERSPROFILE", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432":
		return winLookupEnv(name)
	}
	return ""
}

// winLookupEnv is swapped in tests.
var winLookupEnv = os.Getenv

// winCleanPath normalises a Windows path for comparing.
func winCleanPath(path string) string {
	path = strings.ToLower(strings.ReplaceAll(strings.Trim(path, `" `), "/", `\`))
	path = strings.TrimPrefix(path, `\\?\`)
	for strings.Contains(path[min(1, len(path)):], `\\`) {
		path = path[:1] + strings.ReplaceAll(path[1:], `\\`, `\`)
	}
	return path
}

// winAppRuleName is the name Windows gives the rules it adds for an app
// package's network capabilities: the package family name comes first. They
// show no other limit, so without this they look like rules for any program.
var winAppRuleName = regexp.MustCompile(`^([A-Za-z0-9.-]+_[a-z0-9]{13})-(?:In|Out)-Allow-[A-Za-z]+Capability$`)

// packageFamily is the app package a rule is for, "" for none.
func (r winFwRule) packageFamily() string {
	if m := winAppRuleName.FindStringSubmatch(r.ID); m != nil && r.Package == "" {
		return m[1]
	}
	return r.Package
}

// winProcessPackage returns the family name of a process's app package, ""
// for a program without one. Set on Windows, swapped in tests.
var winProcessPackage = func(int32) (family string, ok bool) { return "", false }

// winMatchPackage applies a rule's app container (a SID) and app package (a
// family name). A process of the package is only a maybe: its rules can also
// depend on the user and on the app's capabilities.
func winMatchPackage(container, family string, p shared.ListeningPort) winMatch {
	if winAddrIsAny(container) && family == "" {
		return winYes
	}
	if strings.EqualFold(p.ProcessName, "System") {
		return winNo
	}
	if own, ok := winProcessPackage(p.ProcessID); ok {
		return winMaybeIf(own != "" && (family == "" || strings.EqualFold(own, family)))
	}
	// Store apps are installed in folders of their own.
	path := winCleanPath(p.ProcessPath)
	return winMaybeIf(path == "" || strings.Contains(path, `\windowsapps\`) || strings.Contains(path, `\systemapps\`) ||
		strings.Contains(path, `\immersivecontrolpanel\`))
}

// addUnprofiled notes the connected interfaces that have no network profile.
func (fw *winFirewall) addUnprofiled(ifaces []netInterface) {
	for _, i := range ifaces {
		known := slices.ContainsFunc(fw.Networks, func(n winFwNetwork) bool { return n.Index == i.index })
		if i.up && !i.loopback && len(i.addrs) > 0 && !known {
			fw.unprofiled = append(fw.unprofiled, winFwNetwork{Interface: i.name, Index: i.index})
		}
	}
}

// withRPC adds the ports registered with the RPC endpoint mapper, nil when
// they couldn't be listed.
func (fw winFirewall) withRPC(registered map[uint16]bool, ports []shared.ListeningPort) winFirewall {
	fw.rpcPorts = registered
	fw.rpcPIDs = map[int32]bool{}
	for _, p := range ports {
		if p.ProcessID > 0 && strings.EqualFold(p.Protocol, "tcp") && registered[p.Port] {
			fw.rpcPIDs[p.ProcessID] = true
		}
	}
	return fw
}

// rpcTCPPort returns the port of an RPC string binding for TCP, such as
// "ncacn_ip_tcp:DESKTOP-1[49664]".
func rpcTCPPort(binding string) (uint16, bool) {
	rest, ok := strings.CutPrefix(binding, "ncacn_ip_tcp:")
	if !ok {
		return 0, false
	}
	_, rest, ok = strings.Cut(rest, "[")
	port, _, closed := strings.Cut(rest, "]")
	n, err := strconv.ParseUint(port, 10, 16)
	return uint16(n), ok && closed && err == nil && n > 0
}

// parsePortRange parses "445" or "5900<sep>5906".
func parsePortRange(s, sep string) (lo, hi uint16, ok bool) {
	from, to, isRange := strings.Cut(s, sep)
	a, err := strconv.ParseUint(strings.TrimSpace(from), 10, 16)
	if err != nil {
		return 0, 0, false
	}
	if !isRange {
		return uint16(a), uint16(a), true
	}
	b, err := strconv.ParseUint(strings.TrimSpace(to), 10, 16)
	if err != nil || b < a {
		return 0, 0, false
	}
	return uint16(a), uint16(b), true
}
