//go:build darwin

package security

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

func TestDarwinFirewallCheck(t *testing.T) {
	on := []shared.FirewallProfile{{Name: "Application Firewall", Enabled: true}}
	tests := []struct {
		name      string
		profiles  []shared.FirewallProfile
		responses map[string]string
		want      string
	}{
		{"state unknown", nil, nil, firewallUnknown},
		{"firewall off", []shared.FirewallProfile{{Name: "Application Firewall"}}, map[string]string{"pfctl -s info": "Status: Disabled"}, firewallDisabled},
		{"block all", on, map[string]string{socketfilterfw + " --getblockall": "Firewall has block all state set to enabled."}, firewallBlocked},
		{"block all via global state", on, map[string]string{socketfilterfw + " --getglobalstate": "Firewall is blocking all non-essential incoming connections. (State = 2)"}, firewallBlocked},
		{"per-app rules", on, map[string]string{
			socketfilterfw + " --getblockall":    "Firewall has block all state set to disabled.",
			socketfilterfw + " --getglobalstate": "Firewall is enabled. (State = 1)",
		}, firewallUnknown},
		{"app allowed", on, map[string]string{
			socketfilterfw + " --getglobalstate": "Firewall is enabled. (State = 1)",
			socketfilterfw + " --listapps":       "Total number of apps = 1 \n1 : /usr/libexec/smbd \n             (Allow incoming connections)\n",
			"pfctl -s info":                      "Status: Disabled",
		}, firewallAllowed},
		{"app allowed, pf unreadable", on, map[string]string{
			socketfilterfw + " --listapps": "Total number of apps = 1 \n1 : /usr/libexec/smbd \n             (Allow incoming connections)\n",
		}, firewallUnknown},
		{"app allowed, another vendor's filter on", on, map[string]string{
			socketfilterfw + " --listapps":                       "Total number of apps = 1 \n1 : /usr/libexec/smbd \n             (Allow incoming connections)\n",
			"pfctl -s info":                                      "Status: Disabled",
			"plutil -convert xml1 -o - " + networkExtensionPrefs: contentFilterPrefs("com.acme.filter"),
		}, firewallUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubDarwinSecurityCommands(t, tt.responses)
			smb := shared.ListeningPort{Protocol: "tcp", Port: 445, ProcessPath: "/usr/libexec/smbd"}
			if got, _ := vp(darwinFirewallCheck(readMacFirewall(tt.profiles), []shared.ListeningPort{smb})(smb)); got != tt.want {
				t.Errorf("verdict = %q, want %q", got, tt.want)
			}
		})
	}
}

// Automatic allows go by the signature, which is checked once per program
// until its file changes.
func TestDarwinFirewallCheck_Signatures(t *testing.T) {
	dir := t.TempDir()
	program := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	apple, downloaded, adhoc := program("apple"), program("downloaded"), program("adhoc")
	verify := "codesign --verify --ignore-resources "
	calls := stubDarwinSecurityCommands(t, map[string]string{
		socketfilterfw + " --listapps":        "Total number of apps = 0 \n",
		socketfilterfw + " --getallowsigned":  "Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software DISABLED.\n",
		"pfctl -s info":                       "Status: Disabled",
		verify + appleSignature + " " + apple: "", verify + downloadedSignature + " " + downloaded: "",
	})
	var ports []shared.ListeningPort
	for _, p := range []string{apple, downloaded, adhoc, launchd} {
		ports = append(ports, shared.ListeningPort{Protocol: "tcp", Port: 8080, Address: "::", ProcessPath: p})
	}
	fw := readMacFirewall([]shared.FirewallProfile{{Name: "Application Firewall", Enabled: true}})
	check := darwinFirewallCheck(fw, ports)
	for i, want := range []string{allowedAny, "unknown per_app_firewall", "unknown per_app_firewall", "unknown per_app_firewall"} {
		if r := check(ports[i]); verdictText(r.v4) != want || verdictText(r.v6) != want {
			t.Errorf("%s: %q, %q; want %q", ports[i].ProcessPath, verdictText(r.v4), verdictText(r.v6), want)
		}
	}
	before := len(*calls)
	darwinFirewallCheck(fw, ports)
	if len(*calls) != before {
		t.Errorf("signatures were checked again: %q", (*calls)[before:])
	}
}

func contentFilterPrefs(kind string) string {
	return plistXML(`<dict><key>$objects</key><array><string>$null</string>` +
		`<dict><key>Enabled</key><true/><key>Provider</key><dict><key>CF$UID</key><integer>2</integer></dict></dict>` +
		`<dict><key>FilterSockets</key><true/><key>FilterPackets</key><false/><key>PluginType</key><dict><key>CF$UID</key><integer>3</integer></dict></dict>` +
		`<string>` + kind + `</string></array></dict>`)
}

func TestOtherContentFilter(t *testing.T) {
	for kind, want := range map[string]bool{"com.apple.ALF.ApplicationFirewall": false, "com.acme.filter": true} {
		v, err := shared.DecodePlistXML([]byte(contentFilterPrefs(kind)))
		if err != nil {
			t.Fatal(err)
		}
		if got := otherContentFilter(v); got != want {
			t.Errorf("%s: %v, want %v", kind, got, want)
		}
	}
	if otherContentFilter(nil) {
		t.Error("no settings: true")
	}
}

// TestMacFirewall_Real reads this Mac's own firewall and logs what the parts
// take. pf needs root, so without it verdicts are mostly unknown.
func TestMacFirewall_Real(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the real commands")
	}
	start := time.Now()
	fw := readMacFirewall(collectFirewallProfiles())
	read := time.Since(start)
	ports := collectListeningPorts()
	start = time.Now()
	darwinFirewallCheck(fw, ports)
	signed := time.Since(start)
	start = time.Now()
	darwinFirewallCheck(fw, ports)
	t.Logf("settings %v, signatures %v, again %v; on %v, %d apps, auto %v/%v, pf known %v, other filter %v", read, signed, time.Since(start),
		fw.alf.enabled, len(fw.alf.apps), fw.alf.allowBuiltIn, fw.alf.allowDownloaded, fw.pf.known, fw.otherFilter)
	if os.Geteuid() == 0 {
		t.Logf("pf: on %v, %d rules, redirects %v", fw.pf.enabled, len(fw.pf.rules), fw.pf.redirects)
		out, err := darwinRunCommand("pfctl", "-v", "-s", "Interfaces")
		t.Logf("pf interfaces: %q, %v", out, err)
		if err != nil {
			t.Error("pf's interfaces couldn't be read as root")
		}
		if !fw.pf.known {
			t.Error("pf couldn't be read as root")
		}
	}
	fw.pf = pfState{known: true}
	check := darwinFirewallCheck(fw, ports)
	counts := map[string]int{}
	for _, p := range withExposure(ports, check) {
		if p.Exposure != nil {
			r := check(p)
			counts[verdictText(r.family(addrFamily(wildcardOr(p.Address))))]++
		}
	}
	t.Logf("with pf taken as off: %v", counts)
}

func wildcardOr(addr string) netip.Addr {
	if a, err := netip.ParseAddr(addr); err == nil {
		return a
	}
	return netip.IPv4Unspecified()
}
