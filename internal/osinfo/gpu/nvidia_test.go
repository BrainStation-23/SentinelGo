//go:build linux || windows

package gpu

import (
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func TestParseNvidiaSerials(t *testing.T) {
	out := "00000000:01:00.0, 0x248410DE, 0x146710DE, 0\r\n" +
		"00000000:02:00.0, 0x20B010DE, 0x134F10DE, 1564720004631\n" +
		"00000000:03:00.0, 0x1EB810DE, 0x12A210DE, [N/A]\n" +
		"0000:04:00.0, 0x1EB810DE, 0x12A210DE, [Not Supported]\n" +
		"garbage line\n\n"
	want := []nvidiaRow{
		{"0000:01:00.0", "248410DE", "146710DE", ""},
		{"0000:02:00.0", "20B010DE", "134F10DE", "1564720004631"},
		{"0000:03:00.0", "1EB810DE", "12A210DE", ""},
		{"0000:04:00.0", "1EB810DE", "12A210DE", ""},
	}
	if got := parseNvidiaSerials(out); !reflect.DeepEqual(got, want) {
		t.Errorf("parseNvidiaSerials =\n%+v\nwant\n%+v", got, want)
	}
}

// The PCI domain is part of a GPU's address: two GPUs at the same bus,
// device and function in different domains are different GPUs.
func TestNormalizeBusID(t *testing.T) {
	for in, want := range map[string]string{
		"01:00.0":          "0000:01:00.0",
		"0000:01:00.0":     "0000:01:00.0",
		"00000000:01:00.0": "0000:01:00.0",
		"0001:01:00.0":     "0001:01:00.0",
		"00000001:01:00.0": "0001:01:00.0",
		"10000:01:00.0":    "10000:01:00.0",
		" 0000:0A:00.0 ":   "0000:0a:00.0",
	} {
		if got := normalizeBusID(in); got != want {
			t.Errorf("normalizeBusID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPnpIDs(t *testing.T) {
	dev, sub := pnpIDs(`PCI\VEN_10DE&DEV_2484&SUBSYS_146710DE&REV_A1\4&2B1F9C3A&0&0008`)
	if dev != "248410DE" || sub != "146710DE" {
		t.Errorf("pnpIDs = (%q, %q)", dev, sub)
	}
	if dev, sub := pnpIDs(`ROOT\BASICDISPLAY\0000`); dev != "" || sub != "" {
		t.Errorf("pnpIDs(non-PCI) = (%q, %q), want empty", dev, sub)
	}
}

// Windows matches nvidia-smi rows by device and subsystem id; two identical
// cards can't be told apart and get no serial.
func TestApplyNvidiaSerialsByPCIID(t *testing.T) {
	gpus := []shared.GPU{
		{Name: "Intel UHD", HardwareID: `PCI\VEN_8086&DEV_9A49&SUBSYS_0A1F1028&REV_01\3&11583659&0&10`},
		{Name: "RTX A2000", HardwareID: `PCI\VEN_10DE&DEV_2531&SUBSYS_151D10DE&REV_A1\4&1&0&0008`},
		{Name: "T4 #1", HardwareID: `PCI\VEN_10DE&DEV_1EB8&SUBSYS_12A210DE&REV_A1\4&2&0&0010`},
		{Name: "T4 #2", HardwareID: `PCI\VEN_10DE&DEV_1EB8&SUBSYS_12A210DE&REV_A1\4&3&0&0018`},
	}
	rows := []nvidiaRow{
		{"01:00.0", "253110DE", "151D10DE", "1322621012345"},
		{"02:00.0", "1EB810DE", "12A210DE", "111"},
		{"03:00.0", "1EB810DE", "12A210DE", "222"},
	}
	applyNvidiaSerialsByPCIID(gpus, rows)
	want := []string{"", "1322621012345", "", ""}
	for i, g := range gpus {
		if g.Serial != want[i] {
			t.Errorf("%s serial = %q, want %q", g.Name, g.Serial, want[i])
		}
	}
}
