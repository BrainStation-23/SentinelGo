package security

import (
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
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
	// The registry has the rules in full: a rule for an app package must be
	// known as one, or it looks like a rule for every program.
	packaged := registryPackageRules(t)
	ix, _ := fw.index(nil)
	found := 0
	for _, r := range fw.Rules {
		family := r.packageFamily()
		if want := packaged[r.ID]; want != "" {
			found++
			if !strings.EqualFold(family, want) {
				t.Errorf("rule %s is for package %s, got %q (property %q)", r.ID, want, family, r.Package)
			}
		}
		if family == "" && strings.EqualFold(r.Action, "Allow") && winAddrIsAny(ix.ports[r.ID].LocalPort) && winAddrIsAny(ix.apps[r.ID].Program) {
			t.Logf("broad allow: %+v, %+v, %+v, %+v, service %s", r, ix.ports[r.ID], ix.apps[r.ID], ix.addrs[r.ID], ix.services[r.ID])
		}
	}
	t.Logf("%d of %d rules for app packages in the registry matched", found, len(packaged))
	if family, ok := processPackage(int32(os.Getpid())); !ok || family != "" { // #nosec G115 -- a process id
		t.Errorf("this test's own package: %q, %v", family, ok)
	}
	ports := collectListeningPorts()
	check := fw.withRPC(rpc, ports).checker(systemInterfaceIndex)
	withPath, verdicts := 0, map[string]int{}
	for _, p := range ports {
		if p.ProcessPath != "" {
			withPath++
		}
		r := check(p)
		t.Logf("%s %s:%d %s: %s", p.Protocol, p.Address, p.Port, p.ProcessName, verdictText(&r))
		verdicts[strings.TrimSpace(r.verdict+" "+r.reason)]++
	}
	t.Logf("%d sockets, %d with a program path, verdicts %v", len(ports), withPath, verdicts)
	if withPath == 0 {
		t.Error("no listener has a program path")
	}
}

// registryPackageRules maps the local firewall rules made for an app package
// to its family name.
func registryPackageRules(t *testing.T) map[string]string {
	t.Helper()
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadValueNames(0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, name := range names {
		rule, _, err := k.GetStringValue(name)
		if err != nil {
			continue
		}
		_, rest, isPackage := strings.Cut(rule, "|PFN=")
		if family, _, _ := strings.Cut(rest, "|"); isPackage {
			if len(out) == 0 {
				t.Logf("a package rule in the registry: %s = %s", name, rule)
			}
			out[name] = family
		}
	}
	return out
}
