package network

// Parsers for the macOS network tools (networksetup, netstat, ifconfig,
// ipconfig, system_profiler). No OS suffix so they are tested everywhere;
// network_darwin.go calls them.

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

func parseHardwarePorts(output string) (friendlyNames map[string]string, serviceNames map[string]string) {
	friendlyNames = make(map[string]string)
	serviceNames = make(map[string]string)
	var currentPort string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			currentPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		} else if strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev != "" && currentPort != "" {
				friendlyNames[dev] = currentPort
				serviceNames[dev] = currentPort
				currentPort = "" // consumed; prevent pairing with the next device line
			}
		}
	}
	return
}

func parseDefaultGatewayFromNetstat(output, ifaceName string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		// columns: Destination Gateway Flags Refs Use Netif
		// The gateway column can be "link#N" for interface routes; only an
		// address is a gateway.
		if len(fields) >= 6 && fields[0] == "default" && fields[5] == ifaceName && isIPAddress(fields[1]) {
			return fields[1]
		}
	}
	return ""
}

func parseDNSServersOutput(output string) []string {
	var servers []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		// Anything that isn't an address ("There aren't any DNS Servers set
		// on Wi-Fi.", error text) is skipped.
		if isIPAddress(line) {
			servers = append(servers, line)
		}
	}
	return servers
}

// macWiFi is what system_profiler says about one connected Wi-Fi interface.
type macWiFi struct {
	rateMbps int64
	info     *shared.WiFiInfo
}

// parseMacWiFi reads `system_profiler SPAirPortDataType -json` into a map
// keyed by interface; only interfaces joined to a network are in it. It
// replaces the airport tool, which macOS no longer ships.
func parseMacWiFi(out string) map[string]macWiFi {
	var raw struct {
		Data []struct {
			Interfaces []struct {
				Name    string         `json:"_name"`
				Current map[string]any `json:"spairport_current_network_information"`
			} `json:"spairport_airport_interfaces"`
		} `json:"SPAirPortDataType"`
	}
	if json.Unmarshal([]byte(out), &raw) != nil {
		return nil
	}
	wifi := map[string]macWiFi{}
	for _, d := range raw.Data {
		for _, i := range d.Interfaces {
			channel, _ := i.Current["spairport_network_channel"].(string)
			if channel == "" {
				continue // not joined; awdl0 is listed with no channel
			}
			ssid, _ := i.Current["_name"].(string)
			if ssid == "<redacted>" {
				ssid = "" // macOS hides the name from apps without Location access
			}
			signal, _ := i.Current["spairport_signal_noise"].(string)
			w := macWiFi{info: &shared.WiFiInfo{
				SSID:           ssid,
				SignalStrength: macWiFiSignal(signal),
				FrequencyBand:  macWiFiBand(channel),
			}}
			if rate, ok := i.Current["spairport_network_rate"].(float64); ok && rate > 0 && rate < 1e6 {
				w.rateMbps = int64(rate)
			}
			wifi[i.Name] = w
		}
	}
	return wifi
}

// macWiFiSignal reads the dBm signal of "-49 dBm / -91 dBm" (signal / noise),
// 0 when it isn't there or is outside the physical range.
func macWiFiSignal(s string) int {
	signal, _, _ := strings.Cut(strings.TrimSpace(s), " ")
	n, err := strconv.Atoi(signal)
	if err != nil || n < -127 || n > 0 {
		return 0
	}
	return n
}

// macWiFiBand reads the band of "153 (5GHz, 40MHz)". Channel numbers alone
// don't tell 6 GHz from the other bands.
func macWiFiBand(channel string) string {
	switch {
	case strings.Contains(channel, "(2GHz"), strings.Contains(channel, "(2.4GHz"):
		return "2.4GHz"
	case strings.Contains(channel, "(5GHz"):
		return "5GHz"
	case strings.Contains(channel, "(6GHz"):
		return "6GHz"
	}
	return ""
}

// macMedia matches the active media of ifconfig: "media: autoselect
// (1000baseT <full-duplex>)", "(10Gbase-T ...)", "(2500Base-T ...)".
var macMedia = regexp.MustCompile(`(?i)media:.*\((\d{1,6})(g?)base`)

// parseMacMediaSpeed reads the negotiated speed in Mbps from `ifconfig <if>`,
// 0 when there is no link or the interface has no such media.
func parseMacMediaSpeed(out string) int64 {
	m := macMedia.FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0
	}
	if m[2] != "" {
		n *= 1000
	}
	return n
}

// macDHCPPacketAddress returns the address assigned by the DHCP packet that
// `ipconfig getpacket <if>` prints, or "".
func macDHCPPacketAddress(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "yiaddr = "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// parseMacServiceDHCP reads how a network service gets its IPv4 address from
// the first line of `networksetup -getinfo <service>`. nil when it says
// neither (IPv4 off, BootP, an error message).
func parseMacServiceDHCP(out string) *bool {
	first, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	switch first = strings.TrimSpace(first); {
	case strings.HasPrefix(first, "DHCP Configuration"):
		return shared.Bool(true)
	case strings.HasPrefix(first, "Manual Configuration"),
		strings.HasPrefix(first, "Manually Using DHCP"): // DHCP gives only the router
		return shared.Bool(false)
	}
	return nil
}
