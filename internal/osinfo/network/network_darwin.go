package network

import (
	"strings"

	psnet "github.com/shirou/gopsutil/v4/net"

	"sentinelgo/internal/osinfo/shared"
)

// hostNet holds the Wi-Fi details system_profiler reports for all interfaces
// at once, read on the first Wi-Fi adapter.
type hostNet struct {
	wifiRead bool
	wifiByIf map[string]macWiFi
}

func newHostNet() *hostNet { return &hostNet{} }

func (h *hostNet) deviceName(psnet.InterfaceStat) string { return "" }

func (h *hostNet) macWiFi(name string) macWiFi {
	if !h.wifiRead {
		h.wifiRead = true
		if out, err := runCommand("system_profiler", "SPAirPortDataType", "-json"); err == nil {
			h.wifiByIf = parseMacWiFi(out)
		}
	}
	return h.wifiByIf[name]
}

func (h *hostNet) wifi(name string) *shared.WiFiInfo { return h.macWiFi(name).info }

// speedMbps returns the current transmit rate of a Wi-Fi adapter and the
// negotiated media speed of any other, 0 when there is no link.
func (h *hostNet) speedMbps(iface psnet.InterfaceStat, adapterType string) int64 {
	if adapterType == "WiFi" {
		return h.macWiFi(iface.Name).rateMbps
	}
	out, err := runCommand("ifconfig", iface.Name)
	if err != nil {
		return 0
	}
	return parseMacMediaSpeed(out)
}

// dhcp reports whether addr came from DHCP: the interface's current DHCP
// packet assigned it, or else the network service's configuration says how
// addresses are set. nil when neither answers (VPNs, bridges).
func (h *hostNet) dhcp(iface psnet.InterfaceStat, addr string) *bool {
	if out, err := runCommand("ipconfig", "getpacket", iface.Name); err == nil && macDHCPPacketAddress(out) == addr {
		return shared.Bool(true)
	}
	_, services := hardwarePortMap()
	svc, ok := services[iface.Name]
	if !ok {
		return nil
	}
	out, err := runCommand("networksetup", "-getinfo", svc)
	if err != nil {
		return nil
	}
	return parseMacServiceDHCP(out)
}

// hardwarePortMap builds interface→friendly-name and interface→service-name maps
// from `networksetup -listallhardwareports`.
func hardwarePortMap() (friendlyNames map[string]string, serviceNames map[string]string) {
	output, err := runCommand("networksetup", "-listallhardwareports")
	if err != nil {
		return make(map[string]string), make(map[string]string)
	}
	return parseHardwarePorts(output)
}

func getFriendlyName(name string) string {
	friendly, _ := hardwarePortMap()
	if v, ok := friendly[name]; ok {
		return v
	}
	return name
}

func getAdapterType(name string) string {
	friendly, _ := hardwarePortMap()
	label := strings.ToLower(friendly[name])
	nl := strings.ToLower(name)
	switch {
	case strings.Contains(label, "wi-fi") || strings.Contains(label, "wifi") || strings.Contains(label, "airport"):
		return "WiFi"
	case strings.Contains(label, "ethernet") || strings.Contains(label, "thunderbolt"):
		return "Ethernet"
	case strings.Contains(label, "bluetooth"):
		return "Bluetooth"
	case strings.HasPrefix(nl, "utun") || strings.HasPrefix(nl, "tun") || strings.HasPrefix(nl, "tap"):
		return "VPN"
	case strings.HasPrefix(nl, "lo"):
		return "Loopback"
	case strings.HasPrefix(nl, "bridge") || strings.HasPrefix(nl, "vmnet"):
		return "Virtual"
	default:
		return "Other"
	}
}

func getDefaultGateway(name string) string {
	output, err := runCommand("netstat", "-nr", "-f", "inet")
	if err != nil {
		return ""
	}
	return parseDefaultGatewayFromNetstat(output, name)
}

func getDNSServers(name string) []string {
	_, services := hardwarePortMap()
	svc, ok := services[name]
	if !ok {
		return nil
	}
	output, err := runCommand("networksetup", "-getdnsservers", svc)
	if err != nil {
		return nil
	}
	return parseDNSServersOutput(output)
}

func getAdapterManufacturer(_ string) string {
	return "Unknown"
}
