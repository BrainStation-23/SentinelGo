package network

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	psnet "github.com/shirou/gopsutil/v4/net"

	"sentinelgo/internal/osinfo/shared"
)

func getFriendlyName(name string) string {
	return name
}

func getAdapterType(name string) string {
	nl := strings.ToLower(name)
	switch {
	case strings.HasPrefix(nl, "wlan") || strings.HasPrefix(nl, "wlp") || strings.HasPrefix(nl, "wl"):
		return "WiFi"
	case strings.HasPrefix(nl, "eth") || strings.HasPrefix(nl, "en") || strings.HasPrefix(nl, "em") ||
		strings.HasPrefix(nl, "eno") || strings.HasPrefix(nl, "enp") || strings.HasPrefix(nl, "ens"):
		return "Ethernet"
	case strings.HasPrefix(nl, "lo"):
		return "Loopback"
	case strings.HasPrefix(nl, "tun") || strings.HasPrefix(nl, "tap") || strings.Contains(nl, "vpn"):
		return "VPN"
	case strings.HasPrefix(nl, "veth") || strings.HasPrefix(nl, "docker") ||
		strings.HasPrefix(nl, "br-") || strings.HasPrefix(nl, "virbr"):
		return "Virtual"
	default:
		return "Other"
	}
}

// networkHostRoot is prefixed to the DHCP lease paths; "" in production, a
// t.TempDir() tree in tests.
var networkHostRoot = ""

// hostNet holds NetworkManager's view of every device, read once.
type hostNet struct {
	nm map[string]bool
}

func newHostNet() *hostNet {
	out, err := runCommand("nmcli", "-t", "-f", "GENERAL,DHCP4", "device", "show")
	if err != nil {
		return &hostNet{}
	}
	return &hostNet{nm: parseNmcliDHCP(out)}
}

func (h *hostNet) deviceName(psnet.InterfaceStat) string { return "" }

func (h *hostNet) wifi(name string) *shared.WiFiInfo { return getWiFiInfo(name) }

// dhcp reports whether addr came from DHCP: the kernel holds it for a limited
// time (how DHCP clients install a lease), NetworkManager says, or it is in a
// systemd-networkd or dhclient lease. nil when none of them answers: a static
// address outside NetworkManager looks the same as one from an unknown client
// with an endless lease.
func (h *hostNet) dhcp(iface psnet.InterfaceStat, addr string) *bool {
	if out, err := runCommand("ip", "-4", "-o", "addr", "show", "dev", iface.Name); err == nil && ipAddrDynamic(out, addr) {
		return shared.Bool(true)
	}
	if v, ok := h.nm[iface.Name]; ok {
		return shared.Bool(v)
	}
	if linuxLeaseHas(iface, addr) {
		return shared.Bool(true)
	}
	return nil
}

// linuxLeaseHas looks for addr in the leases of systemd-networkd (one file
// per interface index) and dhclient.
func linuxLeaseHas(iface psnet.InterfaceStat, addr string) bool {
	// #nosec G304 - fixed system directory
	if data, err := os.ReadFile(networkHostRoot + "/run/systemd/netif/leases/" + strconv.Itoa(iface.Index)); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "ADDRESS="+addr {
				return true
			}
		}
	}
	for _, pat := range []string{"/var/lib/dhcp/*.lease*", "/var/lib/dhclient/*.lease*"} {
		files, _ := filepath.Glob(networkHostRoot + pat)
		for _, f := range files {
			// #nosec G304 - fixed system directories
			if data, err := os.ReadFile(f); err == nil && dhclientLeaseAddress(string(data), iface.Name) == addr {
				return true
			}
		}
	}
	return false
}

// dhclientLeaseAddress returns the address of iface's last lease in a
// dhclient lease file, which appends each renewal; "" when it has none.
func dhclientLeaseAddress(content, iface string) string {
	var ifName, addr, last string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSuffix(strings.TrimSpace(line), ";")
		switch {
		case strings.HasPrefix(line, "lease "):
			ifName, addr = "", ""
		case strings.HasPrefix(line, "interface "):
			ifName = strings.Trim(strings.TrimPrefix(line, "interface "), `"`)
		case strings.HasPrefix(line, "fixed-address "):
			addr = strings.TrimSpace(strings.TrimPrefix(line, "fixed-address "))
		case line == "}":
			if ifName == iface && addr != "" {
				last = addr
			}
		}
	}
	return last
}

// ipAddrDynamic reports whether `ip -4 -o addr show` lists addr with the
// "dynamic" flag: it has a limited lifetime.
func ipAddrDynamic(out, addr string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := range f {
			if f[i] == "inet" && i+1 < len(f) {
				if ip, _, _ := strings.Cut(f[i+1], "/"); ip == addr {
					return slices.Contains(f[i+2:], "dynamic")
				}
			}
		}
	}
	return false
}

// parseNmcliDHCP reads `nmcli -t -f GENERAL,DHCP4 device show`: for each
// device NetworkManager has connected, whether it holds a DHCP lease. Devices
// it doesn't manage, or that something else configured ("connected
// (externally)"), are left out.
func parseNmcliDHCP(out string) map[string]bool {
	devices := map[string]bool{}
	var dev string
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch {
		case key == "GENERAL.DEVICE":
			dev = val
		case key == "GENERAL.STATE" && dev != "" && val == "100 (connected)":
			devices[dev] = false
		case strings.HasPrefix(key, "DHCP4.OPTION"):
			if _, connected := devices[dev]; connected {
				devices[dev] = true
			}
		}
	}
	return devices
}

func (h *hostNet) speedMbps(iface psnet.InterfaceStat, _ string) int64 {
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/speed", iface.Name))
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func getDefaultGateway(name string) string {
	output, err := runCommand("ip", "route", "show", "dev", name)
	if err != nil {
		return ""
	}
	return parseDefaultGatewayFromIPRoute(output)
}

func parseDefaultGatewayFromIPRoute(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "default" && fields[1] == "via" && isIPAddress(fields[2]) {
			return fields[2]
		}
	}
	return ""
}

func getDNSServers(_ string) []string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return parseDNSServersFromResolvConf(string(data))
}

func parseDNSServersFromResolvConf(content string) []string {
	var servers []string
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 && parts[0] == "nameserver" && isIPAddress(parts[1]) {
			servers = append(servers, parts[1])
		}
	}
	return servers
}

func getAdapterManufacturer(name string) string {
	if output, err := shared.ReadFileContent(fmt.Sprintf("/sys/class/net/%s/device/vendor", name)); err == nil {
		vendor := strings.TrimSpace(output)
		if vendor != "" && vendor != "0x0000" {
			return vendor
		}
	}
	return "Unknown"
}

func getWiFiInfo(name string) *shared.WiFiInfo {
	output, err := runCommand("iw", "dev", name, "link")
	if err != nil {
		return nil
	}
	return parseWiFiInfoFromIW(output)
}

func parseWiFiInfoFromIW(output string) *shared.WiFiInfo {
	info := &shared.WiFiInfo{}
	for _, line := range strings.Split(output, "\n") {
		applyIWLine(info, strings.TrimSpace(line))
	}
	if info.SSID == "" {
		return nil
	}
	return info
}

// applyIWLine applies a single line of `iw dev <name> link` output to info.
func applyIWLine(info *shared.WiFiInfo, line string) {
	switch {
	case strings.HasPrefix(line, "SSID:"):
		info.SSID = strings.TrimSpace(strings.TrimPrefix(line, "SSID:"))
	case strings.Contains(line, "signal:"):
		applyIWSignalField(info, line)
	case strings.Contains(line, "freq:"):
		applyIWFreqField(info, line)
	}
}

// applyIWSignalField extracts the "signal: <dBm>" field from an `iw` line.
func applyIWSignalField(info *shared.WiFiInfo, line string) {
	fields := strings.Fields(line)
	for i, f := range fields {
		if f == "signal:" && i+1 < len(fields) {
			if n, err := strconv.Atoi(fields[i+1]); err == nil {
				info.SignalStrength = n
			}
		}
	}
}

// applyIWFreqField extracts the "freq: <MHz>" field from an `iw` line.
func applyIWFreqField(info *shared.WiFiInfo, line string) {
	fields := strings.Fields(line)
	for i, f := range fields {
		if f == "freq:" && i+1 < len(fields) {
			info.FrequencyBand = freqMHzToBand(fields[i+1])
		}
	}
}

func freqMHzToBand(mhzStr string) string {
	mhz, err := strconv.Atoi(mhzStr)
	if err != nil {
		return ""
	}
	switch {
	case mhz >= 2400 && mhz < 2500:
		return "2.4GHz"
	case mhz >= 5000 && mhz < 6000:
		return "5GHz"
	case mhz >= 6000:
		return "6GHz"
	}
	return ""
}
