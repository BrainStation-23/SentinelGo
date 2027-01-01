package security

import (
	"log"
	"strings"
)

// winFirewallScript reads the inbound firewall policy in force from the
// ActiveStore (local rules merged with Group Policy) in one PowerShell start:
// the enabled inbound rules with their port, program, address, service,
// interface, interface-type and (where they limit anything) security filters, each profile's state, default
// inbound action and whether it ignores allow rules ("block all incoming
// connections", AllowInboundRules False), the category and adapter media of
// each connected network, which process hosts each running service, and
// the firewalls registered with Security Center (not on Windows Server).
// Filters are fetched in bulk (-All) and joined to the rules here, which is
// far faster than piping each rule to its filter.
var winFirewallScript = strings.Join([]string{
	`$ErrorActionPreference = 'Stop'`,
	`$ids = @{}`,
	`$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True | ForEach-Object { $ids[$_.InstanceID] = $true; @{ id = $_.InstanceID; action = [string]$_.Action; profile = [int]$_.Profile; dynamic = [bool]$_.RemoteDynamicKeywordAddresses } })`,
	`$ports = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; protocol = [string]$_.Protocol; local_port = (@($_.LocalPort) -join ',') } })`,
	`$apps = @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; program = [string]$_.Program; package = [string]$_.Package } })`,
	`$addrs = @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; local_address = (@($_.LocalAddress) -join ','); remote_address = (@($_.RemoteAddress) -join ',') } })`,
	`$svcs = @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; service = [string]$_.Service } })`,
	`$ifaces = @(Get-NetFirewallInterfaceFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; interface = (@($_.InterfaceAlias) -join ',') } })`,
	`$iftypes = @(Get-NetFirewallInterfaceTypeFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; interface_type = [string]$_.InterfaceType } })`,
	`$sec = @(Get-NetFirewallSecurityFilter -PolicyStore ActiveStore -All | Where-Object { $ids.ContainsKey($_.InstanceID) } | ForEach-Object { @{ id = $_.InstanceID; authenticated = ([string]$_.Authentication -ne 'NotRequired'); override = [bool]$_.OverrideBlockRules; local_user = [string]$_.LocalUser; remote_user = [string]$_.RemoteUser; remote_machine = [string]$_.RemoteMachine } } | Where-Object { $_.authenticated -or $_.override -or (($_.local_user, $_.remote_user, $_.remote_machine) -match '.' -ne 'Any') })`,
	`$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { @{ name = [string]$_.Name; enabled = ([string]$_.Enabled -ne 'False'); default_inbound = [string]$_.DefaultInboundAction; block_all_inbound = ([string]$_.AllowInboundRules -eq 'False') } })`,
	`$media = @{}; Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $media[[int]$_.ifIndex] = [string]$_.PhysicalMediaType }`,
	`$networks = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { @{ interface = [string]$_.InterfaceAlias; index = [int]$_.InterfaceIndex; category = [string]$_.NetworkCategory; media = [string]$media[[int]$_.InterfaceIndex] } })`,
	`$hosted = @(Get-CimInstance Win32_Service -Filter 'ProcessId > 0' -ErrorAction SilentlyContinue | ForEach-Object { @{ name = [string]$_.Name; pid = [int]$_.ProcessId } })`,
	`$products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction SilentlyContinue | ForEach-Object { @{ name = [string]$_.displayName; state = [int]$_.productState } })`,
	`@{ rules = $rules; ports = $ports; apps = $apps; addrs = $addrs; services = $svcs; ifaces = $ifaces; iface_types = $iftypes; profiles = $profiles; networks = $networks; hosted = $hosted; security = $sec; products = $products } | ConvertTo-Json -Compress -Depth 4`,
}, "; ")

// collectWindowsFirewall reads the inbound firewall policy. ok is false when
// it can't be read (e.g. the agent isn't running elevated), and every risky
// service then gets the verdict "unknown".
func collectWindowsFirewall() (winFirewall, bool) {
	out, err := windowsRunPowerShell(winFirewallScript)
	if err != nil {
		log.Printf("security: firewall rules: %v", err)
		return winFirewall{}, false
	}
	fw, ok := parseWinFirewall(out)
	if !ok {
		log.Printf("security: firewall rules: unexpected probe output")
		return fw, false
	}
	if ifaces, err := listInterfaces(); err == nil {
		fw.addUnprofiled(ifaces)
	}
	fw.rpcPorts = registeredRPCPorts()
	return fw, ok
}
