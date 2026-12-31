package network

// Fuzz target for the macOS network parsers (networksetup, netstat, ifconfig,
// ipconfig, system_profiler).
//
// The seed corpus runs as an ordinary unit test under `go test ./...`.
// To fuzz: go test -run='^$' -fuzz='^FuzzDarwinNetworkParsers$' -fuzztime=1m ./internal/osinfo/network/

import "testing"

func FuzzDarwinNetworkParsers(f *testing.F) {
	for _, s := range []string{
		networksetupHardwarePorts, netstatOutput, airPortJSON, dhcpPacket, dnsOutput, dnsOutputNone,
		"media: autoselect (999999Gbase-T)", "media: (base", "default link#17 UCSIg 0 0 en0",
		"DHCP Configuration", "yiaddr = ", "Hardware Port:\nDevice:", "", "\n",
	} {
		f.Add(s, "en0")
	}

	f.Fuzz(func(t *testing.T, output, iface string) {
		_, _ = parseHardwarePorts(output)
		if n := parseMacMediaSpeed(output); n < 0 {
			t.Fatalf("parseMacMediaSpeed = %d, want >= 0", n)
		}
		if gw := parseDefaultGatewayFromNetstat(output, iface); gw != "" && !isIPAddress(gw) {
			t.Fatalf("gateway %q is not an IP address", gw)
		}
		for _, s := range parseDNSServersOutput(output) {
			if !isIPAddress(s) {
				t.Fatalf("DNS server %q is not an IP address", s)
			}
		}
		_, _ = macDHCPPacketAddress(output), parseMacServiceDHCP(output)
		for _, w := range parseMacWiFi(output) {
			if w.rateMbps < 0 {
				t.Fatalf("rate = %d, want >= 0", w.rateMbps)
			}
			if w.info.SignalStrength < -127 || w.info.SignalStrength > 0 {
				t.Fatalf("SignalStrength = %d dBm, want -127..0", w.info.SignalStrength)
			}
		}
	})
}
