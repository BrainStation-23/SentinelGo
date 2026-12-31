//go:build darwin

package network

import (
	"errors"
	"strings"
	"testing"

	psnet "github.com/shirou/gopsutil/v4/net"
)

func TestGet_Darwin_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live network adapter collection in -short mode")
	}
	adapters := Get()
	for i, a := range adapters {
		t.Logf("adapter[%d]: name=%s friendly=%s type=%s status=%s connected=%v gw=%s dns=%v wifi=%v",
			i, a.InterfaceName, a.FriendlyName, a.AdapterType, a.Status, a.IsConnected,
			a.DefaultGateway, a.DNSServers, a.WiFi)
		if a.AdapterType == "" {
			t.Errorf("adapter[%d] %s: AdapterType is empty", i, a.InterfaceName)
		}
	}
}

// stubNetworkCommands makes runCommand answer from outputs, keyed by the
// whole command line; any other command fails.
func stubNetworkCommands(t *testing.T, outputs map[string]string) {
	t.Helper()
	orig := runCommand
	runCommand = func(name string, args ...string) (string, error) {
		if out, ok := outputs[strings.Join(append([]string{name}, args...), " ")]; ok {
			return out, nil
		}
		return "", errors.New("command failed: " + name)
	}
	t.Cleanup(func() { runCommand = orig })
}

func testIface(name string) psnet.InterfaceStat {
	return psnet.InterfaceStat{Name: name, Flags: []string{"up"}, Addrs: []psnet.InterfaceAddr{{Addr: "10.103.5.92/23"}, {Addr: "169.254.3.4/16"}}}
}

func TestBuildAdapter_Darwin(t *testing.T) {
	stubNetworkCommands(t, map[string]string{
		"networksetup -listallhardwareports":                networksetupHardwarePorts,
		"system_profiler SPAirPortDataType -json":           airPortJSON,
		"ipconfig getpacket en0":                            dhcpPacket,
		"ifconfig en1":                                      "en1: flags=8863<UP>\n\tmedia: autoselect (2500Base-T <full-duplex>)\n",
		"networksetup -getinfo Thunderbolt Ethernet Slot 1": "Manual Configuration\nIP address: 10.103.5.92\n",
	})
	host := newHostNet()
	wifi := buildAdapter(host, testIface("en0"))
	if wifi.SpeedMbps != 400 || wifi.WiFi == nil || wifi.WiFi.FrequencyBand != "5GHz" {
		t.Errorf("en0 = %+v, wifi %+v", wifi, wifi.WiFi)
	}
	if d := wifi.IPv4Addresses[0].IsDHCP; d == nil || !*d {
		t.Errorf("en0 is_dhcp = %v, want true", d)
	}
	if d := wifi.IPv4Addresses[1].IsDHCP; d != nil {
		t.Errorf("link-local is_dhcp = %v, want omitted", *d)
	}
	wired := buildAdapter(host, testIface("en1"))
	if d := wired.IPv4Addresses[0].IsDHCP; wired.SpeedMbps != 2500 || d == nil || *d {
		t.Errorf("en1 speed %d, is_dhcp %v; want 2500, false", wired.SpeedMbps, d)
	}
}

func TestBuildAdapter_CommandsFail(t *testing.T) {
	stubNetworkCommands(t, nil)
	a := buildAdapter(newHostNet(), testIface("en0"))
	if a.IPv4Addresses[0].IsDHCP != nil || a.SpeedMbps != 0 || a.WiFi != nil || a.DefaultGateway != "" || a.DNSServers != nil {
		t.Errorf("got %+v, want nothing definite", a)
	}
	// The interface is known, but how it gets its address isn't.
	stubNetworkCommands(t, map[string]string{"networksetup -listallhardwareports": networksetupHardwarePorts})
	a = buildAdapter(newHostNet(), testIface("en0"))
	if a.IPv4Addresses[0].IsDHCP != nil || a.SpeedMbps != 0 || a.WiFi != nil {
		t.Errorf("got %+v, want no DHCP, speed or Wi-Fi", a)
	}
}
