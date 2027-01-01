package gpu

import (
	"errors"
	"testing"
)

func TestFormatVRAMBytes(t *testing.T) {
	const (
		MB = int64(1024 * 1024)
		GB = 1024 * MB
	)
	// uint32Near4GB = 4*GB - MB
	const near4GB = 4*GB - MB

	tests := []struct {
		name  string
		input int64
		want  string
	}{
		{"1 KB", 1024, "1 KB"},
		{"512 MB", 512 * MB, "512 MB"},
		{"1 GB", 1 * GB, "1 GB"},
		{"2 GB", 2 * GB, "2 GB"},
		{"4 GB minus 1 MB overflows uint32 boundary", near4GB, ">= 4 GB"},
		{"uint32 max (4294967295) is reported as overflow", 4294967295, ">= 4 GB"},
		// Cards over 4 GB overflow the WMI uint32 field and show as large near-max numbers.
		{"8 GB card overflows uint32", 8*GB - 1, ">= 4 GB"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := formatVRAMBytes(tc.input)
			if got != tc.want {
				t.Errorf("formatVRAMBytes(%d) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestGetGPUs_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	gpus := Get()
	// On a real Windows machine there is always at least one GPU.
	if len(gpus) == 0 {
		t.Fatal("Get() returned no GPUs")
	}
	for i, g := range gpus {
		if g.Name == "" || g.Name == "Unknown" {
			t.Errorf("GPU[%d].Name is empty or Unknown", i)
		}
		t.Logf("gpu[%d]: name=%q manufacturer=%q arch=%q vram=%q status=%q driver=%q",
			i, g.Name, g.Manufacturer, g.Architecture, g.DedicatedVRAM, g.CurrentStatus, g.DriverVersion)
	}
}

func TestParseWindowsGPUItem_SubsystemID(t *testing.T) {
	g := parseWindowsGPUItem(map[string]any{
		"Name":        "NVIDIA GeForce RTX 3060",
		"PNPDeviceID": `PCI\VEN_10DE&DEV_2504&SUBSYS_397D1458&REV_A1\4&1A2B3C4D&0&0008`,
	})
	if g.SubsystemID != "397D1458" {
		t.Errorf("SubsystemID = %q, want 397D1458", g.SubsystemID)
	}
}

func TestGetGPUs_CommandFails(t *testing.T) {
	orig := runPowerShell
	t.Cleanup(func() { runPowerShell = orig })
	runPowerShell = func(string) (string, error) { return "", errors.New("command failed") }
	if gpus := getGPUs(); len(gpus) != 0 {
		t.Errorf("got %+v, want none", gpus)
	}
}

// An AMD processor's GPU: integrated, shared memory, with its driver date.
func TestParseWindowsGPUItem_AMDIntegrated(t *testing.T) {
	g := parseWindowsGPUItem(map[string]any{
		"Name": "AMD Radeon(TM) Graphics", "AdapterCompatibility": "Advanced Micro Devices, Inc.",
		"AdapterRAM": float64(536870912), "DriverDate": "2026-03-04",
	})
	if g.Architecture != "Integrated" || g.SharedVRAM != "512 MB" || g.DedicatedVRAM != "Unknown" || g.DriverDate != "2026-03-04" {
		t.Errorf("got %+v", g)
	}
}
