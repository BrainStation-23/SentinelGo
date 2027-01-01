package security

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// winFwFixture is probe output from a workstation on a Public network, with
// the firewall on and blocking inbound by default. It has the stock "File and
// Printer Sharing (SMB-In)" rule for Domain and Private, an RDP rule for
// every profile, and keyword-port and ICMP rules that must never match.
const winFwFixture = `{
 "rules": [
  {"id": "FPS-SMB-In-TCP", "action": "Allow", "profile": 3},
  {"id": "RemoteDesktop-UserMode-In-TCP", "action": "Allow", "profile": 0},
  {"id": "RPCSS-In", "action": "Allow", "profile": 0},
  {"id": "ICMP4-In", "action": "Allow", "profile": 0},
  {"id": "VNC-Range", "action": "Allow", "profile": 4},
  {"id": "Block-VNC-5901", "action": "Block", "profile": 0}
 ],
 "ports": [
  {"id": "FPS-SMB-In-TCP", "protocol": "TCP", "local_port": "445"},
  {"id": "RemoteDesktop-UserMode-In-TCP", "protocol": "TCP", "local_port": "3389"},
  {"id": "RPCSS-In", "protocol": "TCP", "local_port": "RPCEPMap"},
  {"id": "ICMP4-In", "protocol": "ICMPv4", "local_port": "RPC"},
  {"id": "VNC-Range", "protocol": "TCP", "local_port": "5800,5900-5906"},
  {"id": "Block-VNC-5901", "protocol": "6", "local_port": "5901"}
 ],
 "apps": [
  {"id": "FPS-SMB-In-TCP", "program": "System"},
  {"id": "RemoteDesktop-UserMode-In-TCP", "program": "%SystemRoot%\\system32\\svchost.exe"},
  {"id": "RPCSS-In", "program": "%systemroot%\\system32\\svchost.exe"},
  {"id": "ICMP4-In", "program": "System"},
  {"id": "VNC-Range", "program": "Any"},
  {"id": "Block-VNC-5901", "program": "Any"}
 ],
 "addrs": [
  {"id": "FPS-SMB-In-TCP", "local_address": "Any", "remote_address": "LocalSubnet"},
  {"id": "RemoteDesktop-UserMode-In-TCP", "local_address": "Any", "remote_address": "Any"},
  {"id": "RPCSS-In", "local_address": "Any", "remote_address": "Any"},
  {"id": "ICMP4-In", "local_address": "Any", "remote_address": "Any"},
  {"id": "VNC-Range", "local_address": "Any", "remote_address": "Any"},
  {"id": "Block-VNC-5901", "local_address": "Any", "remote_address": "Any"}
 ],
 "services": [
  {"id": "FPS-SMB-In-TCP", "service": "Any"},
  {"id": "RemoteDesktop-UserMode-In-TCP", "service": "Any"},
  {"id": "RPCSS-In", "service": "Any"},
  {"id": "ICMP4-In", "service": "Any"},
  {"id": "VNC-Range", "service": "Any"},
  {"id": "Block-VNC-5901", "service": "Any"}
 ],
 "ifaces": [
  {"id": "FPS-SMB-In-TCP", "interface": "Any"},
  {"id": "RemoteDesktop-UserMode-In-TCP", "interface": "Any"},
  {"id": "RPCSS-In", "interface": "Any"},
  {"id": "ICMP4-In", "interface": "Any"},
  {"id": "VNC-Range", "interface": "Any"},
  {"id": "Block-VNC-5901", "interface": "Any"}
 ],
 "iface_types": [
  {"id": "FPS-SMB-In-TCP", "interface_type": "Any"},
  {"id": "RemoteDesktop-UserMode-In-TCP", "interface_type": "Any"},
  {"id": "RPCSS-In", "interface_type": "Any"},
  {"id": "ICMP4-In", "interface_type": "Any"},
  {"id": "VNC-Range", "interface_type": "Any"},
  {"id": "Block-VNC-5901", "interface_type": "Any"}
 ],
 "profiles": [
  {"name": "Domain", "enabled": true, "default_inbound": "Block"},
  {"name": "Private", "enabled": true, "default_inbound": "NotConfigured"},
  {"name": "Public", "enabled": true, "default_inbound": "Block"}
 ],
 "networks": [{"interface": "Ethernet", "category": "Public"}]
}`

func mustWinFirewall(t *testing.T) winFirewall {
	t.Helper()
	fw, ok := parseWinFirewall(winFwFixture)
	if !ok {
		t.Fatal("parseWinFirewall(fixture) failed")
	}
	return fw
}

func TestWinFirewall_Check(t *testing.T) {
	tests := []struct {
		name     string
		networks []winFwNetwork // nil = the fixture's Public network
		port     shared.ListeningPort
		verdict  string
		profiles []string
	}{
		{
			name:    "SMB rule covers Domain and Private only",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"},
			verdict: firewallBlocked,
		},
		{
			name:     "SMB on a Private network",
			networks: []winFwNetwork{{Interface: "Wi-Fi", Category: "Private"}},
			port:     shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"},
			verdict:  firewallAllowed, profiles: []string{"Private"},
		},
		{
			name:     "domain network uses the Domain profile",
			networks: []winFwNetwork{{Interface: "Ethernet", Category: "DomainAuthenticated"}, {Interface: "VPN", Category: "Public"}},
			port:     shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"},
			verdict:  firewallAllowed, profiles: []string{"Domain"},
		},
		{
			name:     "no connected network checks every profile",
			networks: []winFwNetwork{},
			port:     shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"},
			verdict:  firewallAllowed, profiles: []string{"Domain", "Private"},
		},
		{
			name:    "RDP rule for any profile, svchost listener",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 3389, ProcessName: "svchost.exe"},
			verdict: firewallAllowed, profiles: []string{"Public"},
		},
		{
			name:    "program filter doesn't match another process",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 3389, ProcessName: "xrdp"},
			verdict: firewallBlocked,
		},
		{
			name:    "unknown process matches any program filter",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 3389},
			verdict: firewallAllowed, profiles: []string{"Public"},
		},
		{
			name:    "protocol mismatch",
			port:    shared.ListeningPort{Protocol: "udp", Port: 3389, ProcessName: "svchost.exe"},
			verdict: firewallBlocked,
		},
		{
			name:    "port in a range",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 5903, ProcessName: "vncserver"},
			verdict: firewallAllowed, profiles: []string{"Public"},
		},
		{
			name:    "block rule wins over allow",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 5901, ProcessName: "vncserver"},
			verdict: firewallBlocked,
		},
		{
			name:    "RPC endpoint mapper keyword is port 135",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 135, ProcessName: "svchost.exe"},
			verdict: firewallAllowed, profiles: []string{"Public"},
		},
		{
			name:    "and no other port",
			port:    shared.ListeningPort{Protocol: "tcp", Port: 136, ProcessName: "svchost.exe"},
			verdict: firewallBlocked,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fw := mustWinFirewall(t)
			if tt.networks != nil {
				fw.Networks = tt.networks
			}
			verdict, profiles := vp(fw.checker(nil)(tt.port))
			if verdict != tt.verdict || !slices.Equal(profiles, tt.profiles) {
				t.Errorf("check = %q, %q; want %q, %q", verdict, profiles, tt.verdict, tt.profiles)
			}
		})
	}
}

func TestWinFirewall_ProfileDisabled(t *testing.T) {
	fw := mustWinFirewall(t)
	fw.Profiles[2].Enabled = false // Public
	verdict, profiles := vp(fw.checker(nil)(shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"}))
	if verdict != firewallDisabled || !slices.Equal(profiles, []string{"Public"}) {
		t.Errorf("check = %q, %q; want disabled on Public", verdict, profiles)
	}
}

func TestWinFirewall_DefaultInboundAllow(t *testing.T) {
	fw := mustWinFirewall(t)
	fw.Profiles[2].DefaultInbound = "Allow"
	if verdict, _ := vp(fw.checker(nil)(shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"})); verdict != firewallAllowed {
		t.Errorf("verdict = %q, want allowed", verdict)
	}
}

func TestWinFirewall_MissingProfileIsUnknown(t *testing.T) {
	fw := mustWinFirewall(t)
	fw.Profiles = fw.Profiles[:2] // no Public state
	if verdict, _ := vp(fw.checker(nil)(shared.ListeningPort{Protocol: "tcp", Port: 445})); verdict != firewallUnknown {
		t.Errorf("verdict = %q, want unknown", verdict)
	}
}

func TestParseWinFirewall_Unusable(t *testing.T) {
	for _, out := range []string{"", "not json", `{"rules": []}`} {
		if _, ok := parseWinFirewall(out); ok {
			t.Errorf("parseWinFirewall(%q) ok, want false", out)
		}
	}
}

func TestWinFirewall_NetworkProfiles(t *testing.T) {
	fw := winFirewall{Networks: []winFwNetwork{
		{Interface: "Ethernet", Category: "DomainAuthenticated"},
		{Interface: "Wi-Fi", Category: "Private"},
		{Interface: "Odd", Category: "Unknown"},
	}}
	got := fw.networkProfiles()
	want := []shared.NetworkFirewallProfile{{Interface: "Ethernet", Profile: "Domain"}, {Interface: "Wi-Fi", Profile: "Private"}}
	if !slices.Equal(got, want) {
		t.Errorf("networkProfiles = %+v, want %+v", got, want)
	}
}

// TestWinFirewall_MissingFilterIsUnknown: a rule whose port or program
// filter the probe didn't return must not act as "any port"/"any program".
func TestWinFirewall_MissingFilterIsUnknown(t *testing.T) {
	smb := shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"}
	fw := mustWinFirewall(t)
	fw.Ports = fw.Ports[1:] // FPS-SMB-In-TCP's port filter is missing
	if got, _ := vp(fw.checker(nil)(smb)); got != firewallUnknown {
		t.Errorf("missing port filter: %q, want unknown", got)
	}
	fw = mustWinFirewall(t)
	fw.Apps = fw.Apps[1:]
	if got, _ := vp(fw.checker(nil)(smb)); got != firewallUnknown {
		t.Errorf("missing program filter: %q, want unknown", got)
	}
	fw = mustWinFirewall(t)
	fw.Addrs = fw.Addrs[1:]
	if got, _ := vp(fw.checker(nil)(smb)); got != firewallUnknown {
		t.Errorf("missing address filter: %q, want unknown", got)
	}
	fw = mustWinFirewall(t)
	fw.Services = fw.Services[1:]
	if got, _ := vp(fw.checker(nil)(smb)); got != firewallUnknown {
		t.Errorf("missing service filter: %q, want unknown", got)
	}
	fw = mustWinFirewall(t)
	fw.Ifaces = fw.Ifaces[1:]
	if got, _ := vp(fw.checker(nil)(smb)); got != firewallUnknown {
		t.Errorf("missing interface filter: %q, want unknown", got)
	}
	fw = mustWinFirewall(t)
	fw.IfaceTypes = fw.IfaceTypes[1:]
	if got, _ := vp(fw.checker(nil)(smb)); got != firewallUnknown {
		t.Errorf("missing interface type filter: %q, want unknown", got)
	}
}

// TestWinFirewall_InterfaceProfile: a socket bound to one interface is
// governed by that network's profile only; a wildcard socket by every
// connected network's.
func TestWinFirewall_InterfaceProfile(t *testing.T) {
	fw := mustWinFirewall(t)
	fw.Networks = []winFwNetwork{
		{Interface: "Wi-Fi", Index: 7, Category: "Public"},
		{Interface: "Ethernet", Index: 3, Category: "Private"},
	}
	ifaceIndex := func(a netip.Addr) (int, bool) {
		switch a.String() {
		case "192.168.1.20":
			return 7, true // Wi-Fi
		case "10.0.0.20":
			return 3, true // Ethernet
		case "172.20.0.1":
			return 9, true // no network profile (e.g. a virtual switch)
		}
		return 0, false
	}
	check := fw.checker(ifaceIndex)
	tests := []struct {
		addr     string
		verdict  string
		profiles []string
	}{
		{"192.168.1.20", firewallBlocked, nil},                 // Public blocks SMB
		{"10.0.0.20", firewallAllowed, []string{"Private"}},    // Private allows it
		{"0.0.0.0", firewallAllowed, []string{"Private"}},      // wildcard: every network
		{"172.20.0.1", firewallAllowed, []string{"Private"}},   // no profile: every network
		{"192.168.99.9", firewallAllowed, []string{"Private"}}, // interface not found
	}
	for _, tt := range tests {
		verdict, profiles := vp(check(shared.ListeningPort{Protocol: "tcp", Port: 445, Address: tt.addr, ProcessName: "System"}))
		if verdict != tt.verdict || !slices.Equal(profiles, tt.profiles) {
			t.Errorf("%s: %q, %q; want %q, %q", tt.addr, verdict, profiles, tt.verdict, tt.profiles)
		}
	}
}

// TestWinFirewall_BlockAllInbound: "block all incoming connections" makes
// the profile ignore its allow rules (Devin's example: an SSH allow rule on
// Public).
func TestWinFirewall_BlockAllInbound(t *testing.T) {
	rdp := shared.ListeningPort{Protocol: "tcp", Port: 3389, ProcessName: "svchost.exe"}
	fw := mustWinFirewall(t)
	fw.Profiles[2].BlockAllInbound = true // Public
	if got, _ := vp(fw.checker(nil)(rdp)); got != firewallBlocked {
		t.Errorf("block all: %q, want blocked", got)
	}
	fw.Profiles[2].DefaultInbound = "Allow"
	if got, _ := vp(fw.checker(nil)(rdp)); got != firewallAllowed {
		t.Errorf("block all, default allow: %q, want allowed", got)
	}
}

// TestWinFirewall_AddressScopes: an allow rule for one local address doesn't
// reach a socket bound to another, and a block rule decides only when it
// covers every connection: any remote address, the socket's address, and
// the listener's program.
func TestWinFirewall_AddressScopes(t *testing.T) {
	const smbRules = `{"rules":[{"id":"allow","action":"Allow","profile":0},{"id":"block","action":"Block","profile":0}],` +
		`"ports":[{"id":"allow","protocol":"TCP","local_port":"445"},{"id":"block","protocol":"TCP","local_port":"445"}],` +
		`"apps":[{"id":"allow","program":"Any"},{"id":"block","program":"%s"}],` +
		`"addrs":[{"id":"allow","local_address":"%s","remote_address":"Any"},{"id":"block","local_address":"%s","remote_address":"%s"}],` +
		`"services":[{"id":"allow","service":"Any"},{"id":"block","service":"Any"}],` +
		`"ifaces":[{"id":"allow","interface":"Any"},{"id":"block","interface":"Any"}],` +
		`"iface_types":[{"id":"allow","interface_type":"Any"},{"id":"block","interface_type":"Any"}],` +
		`"profiles":[{"name":"Public","enabled":true,"default_inbound":"Block"}],"networks":[{"interface":"Ethernet","category":"Public"}]}`
	tests := []struct {
		name                                 string
		blockProgram, allowLocal, blockLocal string
		blockRemote, addr, process           string
		want                                 string
	}{
		{"allow for another local address", "Any", "10.0.0.5", "127.0.0.1", "Any", "192.168.1.20", "System", firewallBlocked},
		{"allow for the socket's address", "Any", "10.0.0.5", "127.0.0.1", "Any", "10.0.0.5", "System", firewallAllowed},
		{"allow for a subnet in mask form", "Any", "10.0.0.0/255.255.255.0", "127.0.0.1", "Any", "10.0.0.5", "System", firewallAllowed},
		{"allow for a range", "Any", "10.0.0.1-10.0.0.9", "127.0.0.1", "Any", "10.0.0.5", "System", firewallAllowed},
		{"allow keyword can't be evaluated", "Any", "LocalSubnet", "127.0.0.1", "Any", "192.168.1.20", "System", firewallAllowed},
		{"allow for one address, wildcard socket", "Any", "10.0.0.5", "127.0.0.1", "Any", "0.0.0.0", "System", firewallAllowed},
		{"block from everywhere wins", "Any", "Any", "Any", "Any", "0.0.0.0", "System", firewallBlocked},
		{"block from one subnet doesn't decide", "Any", "Any", "Any", "10.0.0.0/8", "0.0.0.0", "System", firewallAllowed},
		{"block on the socket's address", "Any", "Any", "10.0.0.5", "Any", "10.0.0.5", "System", firewallBlocked},
		{"block on one address, wildcard socket", "Any", "Any", "10.0.0.5", "Any", "0.0.0.0", "System", firewallAllowed},
		{"program block, matching process", "System", "Any", "Any", "Any", "0.0.0.0", "System", firewallBlocked},
		{"program block, unknown process", "System", "Any", "Any", "Any", "0.0.0.0", "", firewallAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fw, ok := parseWinFirewall(fmt.Sprintf(smbRules, tt.blockProgram, tt.allowLocal, tt.blockLocal, tt.blockRemote))
			if !ok {
				t.Fatal("parseWinFirewall failed")
			}
			if got, _ := vp(fw.checker(nil)(shared.ListeningPort{Protocol: "tcp", Port: 445, Address: tt.addr, ProcessName: tt.process})); got != tt.want {
				t.Errorf("verdict = %q, want %q", got, tt.want)
			}
		})
	}
}

// winScope runs the check and returns the verdict and reported remote scope.
func winScope(fw winFirewall, p shared.ListeningPort) (string, string, []string) {
	r := fw.checker(nil)(p)
	scope, addrs := reportedScope(r)
	return r.verdict, scope, addrs
}

// TestWinFirewall_RemoteScope: whom an allow rule lets in (#251). The stock
// File and Printer Sharing rule admits only the local subnet.
func TestWinFirewall_RemoteScope(t *testing.T) {
	smb := shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessName: "System"}
	private := []winFwNetwork{{Interface: "Ethernet", Category: "Private"}}

	fw := mustWinFirewall(t)
	fw.Networks = private
	if v, scope, _ := winScope(fw, smb); v != firewallAllowed || scope != remoteLocalSubnet {
		t.Errorf("LocalSubnet rule: %q, %q; want allowed, local_subnet", v, scope)
	}

	rdp := shared.ListeningPort{Protocol: "tcp", Port: 3389, ProcessName: "svchost.exe"}
	if v, scope, _ := winScope(mustWinFirewall(t), rdp); v != firewallAllowed || scope != remoteAny {
		t.Errorf("Any rule: %q, %q; want allowed, any", v, scope)
	}

	// A second SMB rule from any address: the widest wins.
	fw = mustWinFirewall(t)
	fw.Networks = private
	fw.Addrs[1].RemoteAddress = "Any"
	fw.Ports[1].LocalPort = "445,3389"
	fw.Apps[1].Program = "Any"
	if v, scope, _ := winScope(fw, smb); v != firewallAllowed || scope != remoteAny {
		t.Errorf("LocalSubnet + Any rules: %q, %q; want allowed, any", v, scope)
	}

	fw = mustWinFirewall(t)
	fw.Networks = private
	fw.Addrs[0].RemoteAddress = "10.10.0.0/16,Intranet"
	if v, scope, addrs := winScope(fw, smb); v != firewallAllowed || scope != remoteSpecific || !slices.Equal(addrs, []string{"10.10.0.0/16", "Intranet"}) {
		t.Errorf("specific rule: %q, %q, %q; want allowed, specific, [10.10.0.0/16 Intranet]", v, scope, addrs)
	}
	fw.Addrs[0].RemoteAddress = "Internet"
	if _, scope, _ := winScope(fw, smb); scope != remoteAny {
		t.Errorf("Internet keyword: %q, want any", scope)
	}
	fw.Addrs[0].RemoteAddress = "DefaultGateway"
	if _, scope, addrs := winScope(fw, smb); scope != remoteSpecific || !slices.Equal(addrs, []string{"DefaultGateway"}) {
		t.Errorf("DefaultGateway keyword: %q, %q; want specific, [DefaultGateway]", scope, addrs)
	}

	fw = mustWinFirewall(t)
	fw.Profiles[2].Enabled = false
	if v, scope, _ := winScope(fw, smb); v != firewallDisabled || scope != remoteAny {
		t.Errorf("profile off: %q, %q; want disabled, any", v, scope)
	}

	fw = mustWinFirewall(t)
	fw.Profiles[2].DefaultInbound = "Allow"
	if v, scope, _ := winScope(fw, smb); v != firewallAllowed || scope != remoteAny {
		t.Errorf("default inbound allow: %q, %q; want allowed, any", v, scope)
	}
}

// TestWinFirewall_InterfaceFilters: an allow rule limited to an interface or
// interface type applies only to connections arriving on it.
func TestWinFirewall_InterfaceFilters(t *testing.T) {
	vnc := shared.ListeningPort{Protocol: "tcp", Port: 5903, ProcessName: "vncserver"} // VNC-Range, Public
	ethernet := []winFwNetwork{{Interface: "Ethernet", Index: 3, Category: "Public", Media: "802.3"}}
	tests := []struct {
		name, alias, ifType string
		networks            []winFwNetwork
		want                string
	}{
		{"Wi-Fi-only rule, socket on Ethernet", "Wi-Fi", "Any", ethernet, firewallBlocked},
		{"Ethernet rule, socket on Ethernet", "Wi-Fi,Ethernet", "Any", ethernet, firewallAllowed},
		{"wireless-type rule, wired network", "Any", "Wireless", ethernet, firewallBlocked},
		{"wired-type rule, wired network", "Any", "Wired, Wireless", ethernet, firewallAllowed},
		{"wireless-type rule, media unknown", "Any", "Wireless", []winFwNetwork{{Interface: "VPN", Category: "Public"}}, firewallAllowed},
		{"Wi-Fi rule, wildcard socket on both networks", "Wi-Fi", "Any", append([]winFwNetwork{{Interface: "Wi-Fi", Category: "Public", Media: "Native 802.11"}}, ethernet...), firewallAllowed},
		{"Wi-Fi rule, no network connected", "Wi-Fi", "Any", []winFwNetwork{}, firewallAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fw := mustWinFirewall(t)
			fw.Networks = tt.networks
			fw.Ifaces[4].Interface = tt.alias
			fw.IfaceTypes[4].InterfaceType = tt.ifType
			if got, _ := vp(fw.checker(nil)(vnc)); got != tt.want {
				t.Errorf("verdict = %q, want %q", got, tt.want)
			}
		})
	}

	// A wildcard socket let in only on Wi-Fi isn't on a public address
	// because Ethernet has one.
	fw := mustWinFirewall(t)
	fw.Networks = append([]winFwNetwork{{Interface: "Wi-Fi", Category: "Public", Media: "Native 802.11"}}, ethernet...)
	fw.Ifaces[4].Interface = "Wi-Fi"
	r := fw.checker(nil)(vnc)
	if r.verdict != firewallAllowed || r.via.includes("Ethernet") || !r.via.includes("Wi-Fi") {
		t.Fatalf("Wi-Fi rule: %q, via %+v; want allowed on Wi-Fi only", r.verdict, r.via)
	}
	stubHostAddrs(t, "Ethernet 8.8.4.4", "Wi-Fi 192.168.1.5")
	if got := findRiskyServices([]shared.ListeningPort{vnc}, fw.checker(nil)); got[0].OnPublicAddress {
		t.Error("allowed on the private Wi-Fi only: OnPublicAddress = true")
	}

	// A block limited to Wi-Fi doesn't block a socket reached on Ethernet.
	fw = mustWinFirewall(t)
	fw.Networks = ethernet
	fw.Ifaces[5].Interface = "Wi-Fi"
	if got, _ := vp(fw.checker(nil)(shared.ListeningPort{Protocol: "tcp", Port: 5901, ProcessName: "vncserver"})); got != firewallAllowed {
		t.Errorf("Wi-Fi-only block on Ethernet: %q, want allowed", got)
	}
}

// TestWinFirewall_ServiceFilter: a rule limited to a Windows service matches
// only a listener whose process hosts it.
func TestWinFirewall_ServiceFilter(t *testing.T) {
	rdp := shared.ListeningPort{Protocol: "tcp", Port: 3389, ProcessName: "svchost.exe", ProcessID: 1240}
	tests := []struct {
		name   string
		hosted []winHostedService
		port   shared.ListeningPort
		want   string
	}{
		{"process hosts the service", []winHostedService{{Name: "TermService", PID: 1240}}, rdp, firewallAllowed},
		{"process hosts other services", []winHostedService{{Name: "Dnscache", PID: 1240}, {Name: "TermService", PID: 900}}, rdp, firewallBlocked},
		{"per-user instance of the service", []winHostedService{{Name: "TermService_4a5b6", PID: 1240}}, rdp, firewallAllowed},
		{"service with a longer name", []winHostedService{{Name: "TermServiceX", PID: 1240}}, rdp, firewallBlocked},
		{"service list unavailable", nil, rdp, firewallAllowed},
		{"listener PID unknown", []winHostedService{{Name: "Dnscache", PID: 1240}}, shared.ListeningPort{Protocol: "tcp", Port: 3389, ProcessName: "svchost.exe"}, firewallAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fw := mustWinFirewall(t)
			fw.Services[1].Service = "termservice"
			fw.Hosted = tt.hosted
			if got, _ := vp(fw.checker(nil)(tt.port)); got != tt.want {
				t.Errorf("verdict = %q, want %q", got, tt.want)
			}
		})
	}
}

// winRule is one rule of winPolicy: unset filters are "Any".
type winRule struct {
	action, proto, ports, program, pkg, local, remote, service string
	dynamic                                                    bool
	sec                                                        winFwSecurityFilter
}

// winPolicy is a firewall on a Private network that blocks by default, with
// the given rules.
func winPolicy(rules ...winRule) winFirewall {
	fw := winFirewall{
		Profiles: []winFwProfile{{Name: "Private", Enabled: true, DefaultInbound: "Block"}, {Name: "Public", Enabled: true, DefaultInbound: "Block"}},
		Networks: []winFwNetwork{{Interface: "Ethernet", Index: 3, Category: "Private"}},
	}
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	for i, r := range rules {
		id := fmt.Sprint(i)
		fw.Rules = append(fw.Rules, winFwRule{ID: id, Action: or(r.action, "Allow"), Dynamic: r.dynamic})
		fw.Ports = append(fw.Ports, winFwPortFilter{ID: id, Protocol: or(r.proto, "TCP"), LocalPort: or(r.ports, "Any")})
		fw.Apps = append(fw.Apps, winFwAppFilter{ID: id, Program: or(r.program, "Any"), Package: r.pkg})
		fw.Addrs = append(fw.Addrs, winFwAddrFilter{ID: id, LocalAddress: or(r.local, "Any"), RemoteAddress: or(r.remote, "Any")})
		fw.Services = append(fw.Services, winFwServiceFilter{ID: id, Service: or(r.service, "Any")})
		fw.Ifaces = append(fw.Ifaces, winFwIfaceFilter{ID: id, Interface: "Any"})
		fw.IfaceTypes = append(fw.IfaceTypes, winFwIfaceTypeFilter{ID: id, InterfaceType: "Any"})
		r.sec.ID = id
		fw.Security = append(fw.Security, r.sec)
	}
	return fw
}

func stubWinEnv(t *testing.T) {
	t.Helper()
	old := winLookupEnv
	t.Cleanup(func() { winLookupEnv = old })
	winLookupEnv = func(name string) string {
		return map[string]string{"SYSTEMROOT": `C:\Windows`, "PROGRAMFILES": `C:\Program Files`, "LOCALAPPDATA": `C:\wrong`}[name]
	}
}

// Each address family is judged on the rules that can apply to it (#751).
func TestWinFirewall_Families(t *testing.T) {
	cases := []struct {
		name   string
		rules  []winRule
		addr   string
		v4, v6 string
	}{
		{"both", []winRule{{ports: "445"}}, "::", allowedAny, allowedAny},
		{"IPv4-only rule, IPv6 socket", []winRule{{ports: "445", remote: "10.0.0.0/8"}}, "::", "allowed specific 10.0.0.0/8", blocked},
		{"IPv4-only rule, bound IPv6 socket", []winRule{{ports: "445", remote: "10.0.0.0/8"}}, "2001:db8::5", "-", blocked},
		{"IPv6 range", []winRule{{ports: "445", remote: "fd00::1-fd00::ff"}}, "::", blocked, "allowed specific fd00::1-fd00::ff"},
		{"IPv6 range on the local address", []winRule{{ports: "445", local: "fd00::1-fd00::ff"}}, "fd00::5", "-", allowedAny},
		{"another local address", []winRule{{ports: "445", local: "fd00::1-fd00::ff"}}, "fd00::500", "-", blocked},
		{"mixed list", []winRule{{ports: "445", remote: "10.0.0.0/255.0.0.0,fe80::/64"}}, "::", "allowed specific 10.0.0.0/255.0.0.0", "allowed specific fe80::/64"},
		{"local subnet of one family", []winRule{{ports: "445", remote: "LocalSubnet4"}}, "::", "allowed local_subnet", blocked},
		{"ranges that cover everything", []winRule{{ports: "445", remote: "1.0.0.0-223.255.255.255"}}, "0.0.0.0", allowedAny, "-"},
		{"block for all of IPv4", []winRule{{ports: "445"}, {action: "Block", ports: "445", remote: "0.0.0.0/0"}}, "::", blocked, allowedAny},
		{"block for the internet only", []winRule{{ports: "445"}, {action: "Block", ports: "445", remote: "Internet"}}, "::", allowedAny, allowedAny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := winPolicy(c.rules...).checker(nil)(shared.ListeningPort{Protocol: "tcp", Port: 445, Address: c.addr, ProcessName: "System"})
			if v4, v6 := winText(r.v4), winText(r.v6); v4 != c.v4 || v6 != c.v6 {
				t.Errorf("got %q, %q; want %q, %q", v4, v6, c.v4, c.v6)
			}
		})
	}
}

func winText(r *firewallResult) string { return verdictText(r) }

// Keyword ports, programs by path, app containers and limited rules (#751).
func TestWinFirewall_Filters(t *testing.T) {
	stubWinEnv(t)
	sameFile := winSameFile
	t.Cleanup(func() { winSameFile = sameFile })
	winSameFile = func(a, _ string) bool { return a == `c:\apps\current\server.exe` }
	const svchost = `%SystemRoot%\system32\svchost.exe`
	app := func(path string) shared.ListeningPort {
		return shared.ListeningPort{Protocol: "tcp", Port: 50000, ProcessName: path[strings.LastIndex(path, `\`)+1:], ProcessPath: path, ProcessID: 70}
	}
	server := app(`C:\Program Files\Acme\server.exe`)
	named := shared.ListeningPort{Protocol: "tcp", Port: 50000, ProcessName: "server.exe"}
	rpc := app(`C:\WINDOWS\System32\svchost.exe`)
	udp := func(port uint16) shared.ListeningPort {
		return shared.ListeningPort{Protocol: "udp", Port: port, ProcessName: "svchost.exe", ProcessPath: `C:\Windows\System32\svchost.exe`}
	}
	system := shared.ListeningPort{Protocol: "tcp", Port: 443, ProcessName: "System", ProcessID: 4}
	limited := winFwSecurityFilter{RemoteMachine: "O:LSD:(A;;CC;;;S-1-5-21-1)"}
	rpcWith := func(ports map[uint16]bool, pids ...int32) func(*winFirewall) {
		return func(fw *winFirewall) {
			fw.rpcPorts, fw.rpcPIDs = ports, map[int32]bool{}
			for _, p := range pids {
				fw.rpcPIDs[p] = true
			}
		}
	}
	cases := []struct {
		name  string
		rules []winRule
		port  shared.ListeningPort
		setup func(*winFirewall)
		want  string
	}{
		{"mDNS", []winRule{{proto: "UDP", ports: "mDNS", program: svchost}}, udp(5353), nil, allowedAny},
		{"mDNS is no other port", []winRule{{proto: "UDP", ports: "mDNS", program: svchost}}, udp(5355), nil, blocked},
		{"registered RPC port", []winRule{{ports: "RPC", program: svchost}}, rpc, rpcWith(map[uint16]bool{50000: true}, 70), allowedAny},
		{"another port of an RPC server", []winRule{{ports: "RPC", program: svchost}}, rpc, rpcWith(map[uint16]bool{50001: true}, 70), unsupported},
		{"a port of no RPC server", []winRule{{ports: "RPC", program: svchost}}, rpc, rpcWith(map[uint16]bool{50001: true}, 71), blocked},
		{"RPC servers unknown", []winRule{{ports: "RPC", program: svchost}}, rpc, nil, unsupported},
		{"unknown keyword", []winRule{{proto: "UDP", ports: "Ply2Disc", program: svchost}}, udp(1900), nil, unsupported},
		{"unknown keyword beside an allow", []winRule{{proto: "UDP", ports: "Ply2Disc"}, {proto: "UDP", ports: "1900"}}, udp(1900), nil, allowedAny},
		{"IP-HTTPS is port 443", []winRule{{ports: "IPHTTPSIn", program: "System"}}, system, nil, unsupported},
		{"Teredo isn't a low port", []winRule{{proto: "UDP", ports: "Teredo"}}, udp(137), nil, blocked},

		{"program by path", []winRule{{program: `%ProgramFiles%\Acme\server.exe`}}, server, nil, allowedAny},
		{"program through a junction", []winRule{{program: `C:\Apps\current\server.exe`}}, server, nil, allowedAny},
		{"another program of the same name", []winRule{{program: `C:\Other\server.exe`}}, server, nil, blocked},
		{"only the name is known", []winRule{{program: `C:\Other\server.exe`}}, named, nil, allowedAny},
		{"block for another program of the same name", []winRule{{}, {action: "Block", program: `C:\Other\server.exe`}}, server, nil, allowedAny},
		{"block by name only isn't certain", []winRule{{}, {action: "Block", program: `C:\Other\server.exe`}}, named, nil, allowedAny},
		{"block by path", []winRule{{}, {action: "Block", program: `c:/program files/acme/SERVER.exe`}}, server, nil, blocked},
		{"a user's own variable", []winRule{{program: `%LOCALAPPDATA%\Acme\server.exe`}}, server, nil, allowedAny},
		{"system rule", []winRule{{program: "System"}}, server, nil, blocked},

		{"rule for a Store app, desktop program", []winRule{{pkg: "S-1-15-2-1"}}, server, nil, blocked},
		{"rule for a Store app, Store app", []winRule{{pkg: "S-1-15-2-1"}}, app(`C:\Program Files\WindowsApps\X_1\x.exe`), nil, unsupported},
		{"block for a Store app", []winRule{{}, {action: "Block", pkg: "S-1-15-2-1"}}, server, nil, allowedAny},
		{"rule for one local user", []winRule{{sec: winFwSecurityFilter{LocalUser: "O:LSD:(A;;CC;;;S-1-5-21-1)"}}}, server, nil, unsupported},

		{"only some computers", []winRule{{sec: limited}}, server, nil, "allowed unknown"},
		{"only authenticated", []winRule{{sec: winFwSecurityFilter{Authenticated: true}}}, server, nil, "allowed unknown"},
		{"some computers on a subnet", []winRule{{remote: "10.0.0.0/8", sec: limited}}, server, nil, "allowed specific 10.0.0.0/8"},
		{"a dynamic keyword", []winRule{{dynamic: true}}, server, nil, "allowed unknown"},
		{"block for some computers", []winRule{{}, {action: "Block", sec: limited}}, server, nil, allowedAny},
		{"an allow that overrides a block", []winRule{{action: "Block"}, {sec: winFwSecurityFilter{Authenticated: true, Override: true, RemoteMachine: limited.RemoteMachine}}}, server, nil, "allowed unknown"},
		{"an ordinary allow doesn't", []winRule{{action: "Block"}, {}}, server, nil, blocked},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fw := winPolicy(c.rules...)
			if c.setup != nil {
				c.setup(&fw)
			}
			c.port.Address = "0.0.0.0"
			r := fw.checker(nil)(c.port)
			if got := verdictText(&r); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// Another vendor's firewall in charge: Windows Firewall being off doesn't
// mean the port is open.
func TestWinFirewall_ThirdParty(t *testing.T) {
	smb := shared.ListeningPort{Protocol: "tcp", Port: 445, Address: "0.0.0.0", ProcessName: "System"}
	for _, c := range []struct {
		name  string
		state int
		on    bool
		want  string
	}{
		{"active", 0x41000, false, "unknown third_party_firewall"},
		{"registered but off", 0x40000, false, "disabled any"},
		{"active beside Windows Firewall", 0x41000, true, blocked},
	} {
		fw := winPolicy()
		fw.Profiles[0].Enabled = c.on
		fw.Products = []winFwProduct{{Name: "Acme Firewall", State: c.state}}
		r := fw.checker(nil)(smb)
		if got := verdictText(&r); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Windows applies the Public profile to an interface it lists no network for.
func TestWinFirewall_UnprofiledInterface(t *testing.T) {
	fw := winPolicy(winRule{ports: "445"})
	fw.Rules[0].Profile = 4 // Public
	check := func(fw winFirewall, addr string) string {
		r := fw.checker(func(a netip.Addr) (int, bool) {
			return map[string]int{"10.0.0.5": 3, "172.20.0.1": 9}[a.String()], true
		})(
			shared.ListeningPort{Protocol: "tcp", Port: 445, Address: addr, ProcessName: "System"})
		return verdictText(&r)
	}
	if got := check(fw, "0.0.0.0"); got != blocked {
		t.Errorf("only the Private network: %q", got)
	}
	vpn := testIface("vEthernet", "172.20.0.1/20")
	vpn.index = 9
	lan := testIface("Ethernet", "10.0.0.5/24")
	lan.index = 3
	fw.addUnprofiled([]netInterface{lan, vpn, {name: "down", index: 11}})
	for addr, want := range map[string]string{"0.0.0.0": allowedAny, "172.20.0.1": allowedAny, "10.0.0.5": blocked} {
		if got := check(fw, addr); got != want {
			t.Errorf("%s with an unprofiled interface: %q, want %q", addr, got, want)
		}
	}
}

func TestRPCTCPPort(t *testing.T) {
	for in, want := range map[string]uint16{
		"ncacn_ip_tcp:DESKTOP-1[49664]": 49664, "ncacn_ip_tcp:0.0.0.0[135]": 135,
		"ncalrpc:[LRPC-1]": 0, "ncacn_np:\\\\HOST[\\pipe\\lsass]": 0, "ncacn_ip_tcp:x": 0, "ncacn_ip_tcp:x[99999]": 0, "": 0,
	} {
		if got, ok := rpcTCPPort(in); got != want && ok || ok != (want != 0) {
			t.Errorf("rpcTCPPort(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
	fw := winFirewall{}.withRPC(map[uint16]bool{49664: true}, []shared.ListeningPort{{Protocol: "tcp", Port: 49664, ProcessID: 8}, {Protocol: "tcp", Port: 80, ProcessID: 9}})
	if !fw.rpcPIDs[8] || fw.rpcPIDs[9] {
		t.Errorf("RPC processes = %v", fw.rpcPIDs)
	}
}

// The rules Windows adds for app packages let any program in on any port,
// but for the package. They're on every Windows device.
func TestWinFirewall_AppPackageRules(t *testing.T) {
	stubWinEnv(t)
	old := winProcessPackage
	t.Cleanup(func() { winProcessPackage = old })
	winProcessPackage = func(pid int32) (string, bool) {
		family, ok := map[int32]string{1: "", 2: "Microsoft.Win32WebViewHost_cw5n1h2txyewy", 3: "Other.App_8wekyb3d8bbwe"}[pid]
		return family, ok
	}
	const program = `C:\Apps\server.exe`
	cases := []struct {
		name, rule, pkg string
		pid             int32
		path, want      string
	}{
		{"program without a package", "Microsoft.Win32WebViewHost_cw5n1h2txyewy-In-Allow-ServerCapability", "", 1, program, blocked},
		{"the package itself", "Microsoft.Win32WebViewHost_cw5n1h2txyewy-In-Allow-ServerCapability", "", 2, program, unsupported},
		{"another package", "Microsoft.Win32WebViewHost_cw5n1h2txyewy-In-Allow-ServerCapability", "", 3, program, blocked},
		{"package property", "{A1}", "Microsoft.Win32WebViewHost_cw5n1h2txyewy", 1, program, blocked},
		{"package not readable, desktop program", "{A1}", "Microsoft.Win32WebViewHost_cw5n1h2txyewy", 9, program, blocked},
		{"package not readable, Store app", "{A1}", "Microsoft.Win32WebViewHost_cw5n1h2txyewy", 9, `C:\Program Files\WindowsApps\X_1\x.exe`, unsupported},
		{"package and path not readable", "{A1}", "Microsoft.Win32WebViewHost_cw5n1h2txyewy", 9, "", unsupported},
		{"a rule someone named alike", "My_server-In-Allow-All", "", 1, program, allowedAny},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			fw := winPolicy(winRule{})
			fw.Rules[0].Package = tt.pkg
			for _, id := range []*string{&fw.Rules[0].ID, &fw.Ports[0].ID, &fw.Apps[0].ID, &fw.Addrs[0].ID, &fw.Services[0].ID, &fw.Ifaces[0].ID, &fw.IfaceTypes[0].ID, &fw.Security[0].ID} {
				*id = tt.rule
			}
			r := fw.checker(nil)(shared.ListeningPort{Protocol: "TCP", Port: 8000, Address: "0.0.0.0", ProcessID: tt.pid, ProcessName: "x.exe", ProcessPath: tt.path})
			if got := verdictText(&r); got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
		})
	}
}
