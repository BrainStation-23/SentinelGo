package network

import (
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// Wi-Fi with different receive and transmit rates, a disconnected Ethernet
// port, and a VPN adapter only the older class lists.
const windowsAdaptersJSON = `{"Adapters":[` +
	`{"Index":12,"Description":"Intel(R) Wi-Fi 6 AX201 160MHz","Receive":866700000,"Transmit":780000000},` +
	`{"Index":7,"Description":"Realtek PCIe GbE Family Controller","Receive":0,"Transmit":0},` +
	`{"Index":9,"Description":"Realtek USB 2.5GbE","Receive":0,"Transmit":2500000000}],` +
	`"Legacy":[{"Index":12,"Description":"Intel(R) Wi-Fi 6 AX201 160MHz","Receive":400000000},` +
	`{"Index":7,"Description":"Realtek PCIe GbE Family Controller","Receive":9223372036854775807},` +
	`{"Index":30,"Description":"WireGuard Tunnel","Receive":100000000000}],` +
	`"Configs":[{"Index":12,"DHCP":true},{"Index":7,"DHCP":true},{"Index":9,"DHCP":false},{"Index":30,"DHCP":null}]}`

func TestParseWindowsAdapters(t *testing.T) {
	want := map[int]windowsAdapter{
		12: {"Intel(R) Wi-Fi 6 AX201 160MHz", 866, shared.Bool(true)},
		7:  {"Realtek PCIe GbE Family Controller", 0, shared.Bool(true)},
		9:  {"Realtek USB 2.5GbE", 2500, shared.Bool(false)},
		30: {"WireGuard Tunnel", 100000, nil},
	}
	if got := parseWindowsAdapters(windowsAdaptersJSON); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// A source that failed is missing; the others still count.
func TestParseWindowsAdapters_Partial(t *testing.T) {
	got := parseWindowsAdapters(`{"Legacy":[{"Index":7,"Description":"NIC","Receive":1000000000}]}`)
	if want := (windowsAdapter{"NIC", 1000, nil}); got[7] != want {
		t.Errorf("only Win32_NetworkAdapter: got %+v, want %+v", got[7], want)
	}
	got = parseWindowsAdapters(`{"Configs":[{"Index":7,"DHCP":false}]}`)
	if a := got[7]; a.dhcp == nil || *a.dhcp || a.speedMbps != 0 {
		t.Errorf("only the configuration: got %+v", a)
	}
	for _, in := range []string{"", "Get-NetAdapter : error", "{}"} {
		if got := parseWindowsAdapters(in); len(got) != 0 {
			t.Errorf("parseWindowsAdapters(%q) = %+v, want none", in, got)
		}
	}
}

func TestBitsToMbps(t *testing.T) {
	for in, want := range map[float64]int64{
		1e9: 1000, 1e10: 10000, 72.2e6: 72, 0: 0, -1: 0, 9223372036854775807: 0, 18446744073709551615: 0,
	} {
		if got := bitsToMbps(in); got != want {
			t.Errorf("bitsToMbps(%g) = %d, want %d", in, got, want)
		}
	}
}
