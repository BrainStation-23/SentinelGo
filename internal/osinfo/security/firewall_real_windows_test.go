package security

import (
	"strings"
	"testing"
	"time"
)

// TestWindowsFirewallProbe_Real runs the real probe and the RPC endpoint
// listing, which no other test does, and logs what they take.
func TestWindowsFirewallProbe_Real(t *testing.T) {
	if testing.Short() {
		t.Skip("runs PowerShell")
	}
	start := time.Now()
	rpc := registeredRPCPorts()
	t.Logf("RPC endpoints: %d TCP ports in %v", len(rpc), time.Since(start))
	if len(rpc) == 0 {
		t.Error("no RPC port found: Windows always has some")
	}
	start = time.Now()
	fw, ok := collectWindowsFirewall()
	took := time.Since(start)
	if !ok {
		t.Skip("the firewall policy can't be read here")
	}
	t.Logf("firewall probe: %v, %d rules, %d limited, %d products, %d networks, %d interfaces without one", took, len(fw.Rules), len(fw.Security), len(fw.Products), len(fw.Networks), len(fw.unprofiled))
	start = time.Now()
	if _, err := windowsRunPowerShell(strings.Join([]string{
		`Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True | Out-Null`,
		`$s = Get-Date; Get-NetFirewallSecurityFilter -PolicyStore ActiveStore -All | Out-Null`,
	}, "; ")); err == nil {
		t.Logf("rules and security filters alone: %v", time.Since(start))
	}
	if _, complete := fw.index(nil); !complete {
		t.Error("the probe left out a filter of some rule")
	}
	for _, p := range fw.Profiles {
		t.Logf("profile %+v", p)
	}
	t.Logf("networks %+v", fw.Networks)
	// Rules that let any program in on any port explain an all-"allowed" host.
	ix, _ := fw.index(nil)
	for _, r := range fw.Rules {
		if strings.EqualFold(r.Action, "Allow") && winAddrIsAny(ix.ports[r.ID].LocalPort) && winAddrIsAny(ix.apps[r.ID].Program) {
			t.Logf("broad allow: %+v, %+v, %+v, %+v, service %s", r, ix.ports[r.ID], ix.apps[r.ID], ix.addrs[r.ID], ix.services[r.ID])
		}
	}
	ports := collectListeningPorts()
	check := fw.withRPC(rpc, ports).checker(systemInterfaceIndex)
	withPath, verdicts := 0, map[string]int{}
	for _, p := range ports {
		if p.ProcessPath != "" {
			withPath++
		}
		r := check(p)
		verdicts[strings.TrimSpace(r.verdict+" "+r.reason)]++
	}
	t.Logf("%d sockets, %d with a program path, verdicts %v", len(ports), withPath, verdicts)
	if withPath == 0 {
		t.Error("no listener has a program path")
	}
}
