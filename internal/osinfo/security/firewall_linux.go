package security

import (
	"net"
	"os"
	"path/filepath"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// linuxFirewall is the state of the host's packet filters.
type linuxFirewall struct {
	// profiles are the firewalls filtering inbound traffic; when none does,
	// the first one that is there, disabled. nil when the host has none or
	// the state is unknown.
	profiles []shared.FirewallProfile
	// unknown: nothing was seen filtering, but the rules in force couldn't be
	// read either, so the firewall can't be called off.
	unknown bool
	// drops: no firewall filters inbound traffic, but some rule drops part of
	// it, so a service may or may not be reachable.
	drops bool
}

// collectLinuxFirewall asks ufw, firewalld, iptables and nftables (#715): an
// installed but inactive ufw says nothing about the others. ufw and firewalld
// load their rules into iptables or nftables, so those are asked only when
// neither manager is on.
func collectLinuxFirewall() linuxFirewall {
	var found []shared.FirewallProfile
	add := func(name string, on bool) { found = append(found, shared.FirewallProfile{Name: name, Enabled: on}) }

	if out, err := securityRunCommand("ufw", "status"); err == nil {
		add("ufw", ufwActive(out))
	}
	// firewall-cmd exits 252 when firewalld is stopped.
	if out, _, err := securityRunCommandOutput("firewall-cmd", "--state"); err == nil {
		switch state := strings.ToLower(strings.TrimSpace(out)); {
		case state == "running":
			add("firewalld", true)
		case strings.Contains(state, "not running"):
			add("firewalld", false)
		}
	}
	if on := enabledProfiles(found); on != nil {
		return linuxFirewall{profiles: on}
	}

	var rules inboundRules
	read := false
	if out, err := securityRunCommand("iptables", "-S"); err == nil {
		if r, ok := parseIptablesInput(out); ok {
			read = true
			rules = rules.merge(r)
			add("iptables", r.filters)
		}
	}
	// iptables-nft shows the same rules in both, so one entry is enough.
	if !rules.filters {
		if out, err := securityRunCommand("nft", "list", "ruleset"); err == nil {
			read = true
			r := parseNftInput(out)
			rules = rules.merge(r)
			add("nftables", r.filters)
		}
	}
	if on := enabledProfiles(found); on != nil {
		return linuxFirewall{profiles: on}
	}
	if !read && (firewallToolInstalled("iptables") || firewallToolInstalled("nft")) {
		return linuxFirewall{unknown: true}
	}
	if len(found) > 0 {
		found = found[:1]
	}
	return linuxFirewall{profiles: found, drops: rules.drops}
}

// ufwActive reads the first line of `ufw status`: "Status: active" or
// "Status: inactive".
func ufwActive(out string) bool {
	first, _, _ := strings.Cut(strings.ToLower(out), "\n")
	return strings.Contains(first, "active") && !strings.Contains(first, "inactive")
}

func enabledProfiles(profiles []shared.FirewallProfile) []shared.FirewallProfile {
	var on []shared.FirewallProfile
	for _, p := range profiles {
		if p.Enabled {
			on = append(on, p)
		}
	}
	return on
}

func firewallToolInstalled(name string) bool {
	_, err := securityLookupBinary(name)
	return err == nil
}

// linuxFirewallCheck returns the firewall check for the firewall that
// collectLinuxFirewall found filtering inbound traffic. Rules loaded straight
// into iptables or nftables aren't evaluated, so they give "unknown"; with no
// firewall at all every risky service is "disabled".
func linuxFirewallCheck(fw linuxFirewall, ports []shared.ListeningPort) firewallCheck {
	for _, p := range fw.profiles {
		if !p.Enabled {
			continue
		}
		switch p.Name {
		case "ufw":
			if out, err := securityRunCommand("ufw", "status", "verbose"); err == nil {
				if st := parseUFWStatus(out); st.active {
					return st.check(parseUFWAppProfiles(readUFWAppProfiles()), newUFWHost(ports, arrivalInterfaces()))
				}
			}
		case "firewalld":
			if out, err := securityRunCommand("firewall-cmd", "--list-all-zones"); err == nil {
				return firewalldCheck(parseFirewalldZones(out), firewalldServicePorts, systemInterfaceName, arrivalInterfaces())
			}
		}
		return constantCheck(firewallUnknown)
	}
	if fw.unknown || fw.drops {
		return constantCheck(firewallUnknown)
	}
	return constantCheck(firewallDisabled)
}

// report returns the firewall state and FirewallEnabled value. A host with no
// firewall at all is reported as off.
func (fw linuxFirewall) report() (shared.FirewallSecurityInfo, *bool) {
	fwSec, enabled := collectFirewallSecurity(fw.profiles), firewallEnabledReport(fw.profiles)
	if len(fw.profiles) == 0 && !fw.unknown {
		fwSec.FirewallState, enabled = "Disabled", shared.Bool(false)
	}
	return fwSec, enabled
}

// readUFWAppProfiles returns the contents of ufw's application profiles.
func readUFWAppProfiles() []string {
	files, _ := filepath.Glob(filepath.Join(securityHostRoot, "/etc/ufw/applications.d", "*"))
	var contents []string
	for _, f := range files {
		// #nosec G304 - fixed system directory
		if data, err := os.ReadFile(f); err == nil {
			contents = append(contents, string(data))
		}
	}
	return contents
}

// firewalldServicePorts resolves a firewalld service to its ports: an admin
// definition in /etc/firewalld/services overrides the packaged one.
func firewalldServicePorts(name string) ([]portSpec, bool) {
	if strings.ContainsAny(name, `/\`) || name == "" {
		return nil, false
	}
	for _, dir := range []string{"/etc/firewalld/services", "/usr/lib/firewalld/services"} {
		// #nosec G304 - fixed system directories; name has no path separators
		if data, err := os.ReadFile(filepath.Join(securityHostRoot, dir, name+".xml")); err == nil {
			return parseFirewalldService(data)
		}
	}
	return nil, false
}

// arrivalInterfaces lists the interfaces that are up, loopback excluded:
// the ways a connection from the network can come in. nil when they can't
// be listed.
func arrivalInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	names := []string{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			names = append(names, iface.Name)
		}
	}
	return names
}
