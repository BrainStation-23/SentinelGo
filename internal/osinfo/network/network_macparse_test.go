package network

import (
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

const networksetupHardwarePorts = `
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: Thunderbolt Ethernet Slot 1
Device: en1
Ethernet Address: 11:22:33:44:55:00

Hardware Port: Bluetooth PAN
Device: en3
Ethernet Address: aa:bb:cc:00:11:22

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 00:00:00:00:00:00
`

const netstatOutput = `
Routing tables

Internet:
Destination        Gateway            Flags        Refs      Use   Netif Expire
default            192.168.1.1        UGScg           0       12      en0
127                127.0.0.1          UCS             0        0      lo0
192.168.1          link#5             UCS             0        0      en0
`

const dnsOutput = `
8.8.8.8
8.8.4.4
`

const dnsOutputNone = `
There aren't any DNS Servers set on Wi-Fi.
`

// airPortJSON is trimmed `system_profiler SPAirPortDataType -json` output
// from macOS 27, which hides the network's name.
const airPortJSON = `{"SPAirPortDataType":[{"spairport_airport_interfaces":[
 {"_name":"en0","spairport_status_information":"spairport_status_connected","spairport_current_network_information":{
  "_name":"<redacted>","spairport_network_channel":"153 (5GHz, 40MHz)","spairport_network_mcs":9,"spairport_network_phymode":"802.11ac",
  "spairport_network_rate":400,"spairport_signal_noise":"-49 dBm / -91 dBm"}},
 {"_name":"awdl0","spairport_current_network_information":{"spairport_network_type":"spairport_network_type_station"}}]}]}`

const dhcpPacket = `op = BOOTREPLY
htype = 1
ciaddr = 0.0.0.0
yiaddr = 10.103.5.92
siaddr = 10.103.5.1
options:
lease_time (uint32): 0x15180
`

func TestParseHardwarePorts(t *testing.T) {
	friendly, services := parseHardwarePorts(networksetupHardwarePorts)

	cases := []struct {
		dev      string
		wantName string
	}{
		{"en0", "Wi-Fi"},
		{"en1", "Thunderbolt Ethernet Slot 1"},
		{"en3", "Bluetooth PAN"},
	}
	for _, c := range cases {
		if got := friendly[c.dev]; got != c.wantName {
			t.Errorf("friendly[%q] = %q, want %q", c.dev, got, c.wantName)
		}
		if got := services[c.dev]; got != c.wantName {
			t.Errorf("services[%q] = %q, want %q", c.dev, got, c.wantName)
		}
	}
	if _, ok := friendly["bridge0"]; !ok {
		t.Error("expected bridge0 to be present in friendly map")
	}
}

func TestParseHardwarePorts_Empty(t *testing.T) {
	friendly, services := parseHardwarePorts("")
	if len(friendly) != 0 {
		t.Errorf("expected empty map, got %v", friendly)
	}
	if len(services) != 0 {
		t.Errorf("expected empty map, got %v", services)
	}
}

func TestParseDefaultGatewayFromNetstat(t *testing.T) {
	tests := []struct {
		name      string
		ifaceName string
		want      string
	}{
		{"en0 gateway found", "en0", "192.168.1.1"},
		{"en1 not in table", "en1", ""},
		{"empty output", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDefaultGatewayFromNetstat(netstatOutput, tc.ifaceName)
			if got != tc.want {
				t.Errorf("parseDefaultGatewayFromNetstat(iface=%q) = %q, want %q", tc.ifaceName, got, tc.want)
			}
		})
	}
}

func TestParseDNSServersOutput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"two servers", dnsOutput, []string{"8.8.8.8", "8.8.4.4"}},
		{"none configured", dnsOutputNone, nil},
		{"empty", "", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDNSServersOutput(tc.input)
			if len(got) != len(tc.want) {
				t.Fatalf("parseDNSServersOutput() = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestParseMacWiFi(t *testing.T) {
	got := parseMacWiFi(airPortJSON)
	want := map[string]macWiFi{"en0": {rateMbps: 400, info: &shared.WiFiInfo{SignalStrength: -49, FrequencyBand: "5GHz"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	named := parseMacWiFi(`{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en1","spairport_current_network_information":` +
		`{"_name":"Office","spairport_network_channel":"5 (6GHz, 160MHz)","spairport_network_rate":"fast","spairport_signal_noise":"weak"}}]}]}`)["en1"]
	if named.info == nil || *named.info != (shared.WiFiInfo{SSID: "Office", FrequencyBand: "6GHz"}) || named.rateMbps != 0 {
		t.Errorf("got %+v, info %+v", named, named.info)
	}
	for _, in := range []string{"", "error", `{"SPAirPortDataType":[]}`, `{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en0"}]}]}`} {
		if got := parseMacWiFi(in); len(got) != 0 {
			t.Errorf("parseMacWiFi(%q) = %+v, want none", in, got)
		}
	}
}

func TestMacWiFiBand(t *testing.T) {
	for in, want := range map[string]string{
		"1 (2GHz, 40MHz)": "2.4GHz", "36 (5GHz, 80MHz)": "5GHz", "37 (6GHz, 160MHz)": "6GHz", "36": "", "": "",
	} {
		if got := macWiFiBand(in); got != want {
			t.Errorf("macWiFiBand(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseMacMediaSpeed(t *testing.T) {
	for in, want := range map[string]int64{
		"\tmedia: autoselect (1000baseT <full-duplex,flow-control>)": 1000,
		"\tmedia: autoselect (100baseTX <full-duplex>)":              100,
		"\tmedia: autoselect (2500Base-T <full-duplex>)":             2500,
		"\tmedia: autoselect (10Gbase-T <full-duplex>)":              10000,
		"\tmedia: 1000baseT <full-duplex> (100baseTX <full-duplex>)": 100,
		"\tmedia: autoselect <full-duplex>":                          0,
		"\tmedia: autoselect (none)\n\tstatus: inactive":             0,
		"\tmedia: autoselect":                                        0,
		"":                                                           0,
	} {
		if got := parseMacMediaSpeed(in); got != want {
			t.Errorf("parseMacMediaSpeed(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestMacDHCP(t *testing.T) {
	if got := macDHCPPacketAddress(dhcpPacket); got != "10.103.5.92" {
		t.Errorf("macDHCPPacketAddress = %q", got)
	}
	if got := macDHCPPacketAddress("ipconfig_get_packet(en4) failed"); got != "" {
		t.Errorf("no packet: got %q", got)
	}
	for in, want := range map[string]*bool{
		"DHCP Configuration\nIP address: 10.0.0.5\n":   shared.Bool(true),
		"Manual Configuration\nIP address: 10.0.0.5\n": shared.Bool(false),
		"Manually Using DHCP Router Configuration\n":   shared.Bool(false),
		"BOOTP Configuration\n":                        nil,
		"** Error: The parameters were not valid.\n":   nil,
		"": nil,
	} {
		if got := parseMacServiceDHCP(in); !reflect.DeepEqual(got, want) {
			t.Errorf("parseMacServiceDHCP(%q) = %v, want %v", in, got, want)
		}
	}
}
