package gpu

import "testing"

func TestWindowsGPUArchitecture(t *testing.T) {
	tests := []struct {
		name         string
		vmt          int
		manufacturer string
		want         string
	}{
		// VideoMemoryType takes priority
		{"vmt 3 = Discrete", 3, "Intel Corporation", "Discrete"},
		{"vmt 4 = Integrated", 4, "NVIDIA", "Integrated"},

		// Ambiguous/absent vmt falls back to manufacturer
		{"vmt 0 Intel → Integrated", 0, "Intel Corporation", "Integrated"},
		{"vmt 1 Intel → Integrated", 1, "Intel Corporation", "Integrated"},
		{"vmt 0 NVIDIA → Discrete", 0, "NVIDIA", "Discrete"},
		{"vmt 2 AMD → Discrete", 2, "Advanced Micro Devices, Inc.", "Discrete"},
		{"vmt 0 ATI → Discrete", 0, "ATI Technologies Inc.", "Discrete"},
		{"vmt 0 apple → Integrated", 0, "Apple Inc.", "Integrated"},
		{"vmt 0 unknown mfr → Unknown", 0, "VMware", "Unknown"},
		{"vmt 0 empty mfr → Unknown", 0, "", "Unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := windowsGPUArchitecture(tc.vmt, tc.manufacturer, "")
			if got != tc.want {
				t.Errorf("windowsGPUArchitecture(%d, %q) = %q, want %q", tc.vmt, tc.manufacturer, got, tc.want)
			}
		})
	}
}

func TestWindowsGPUArchitecture_AMD(t *testing.T) {
	const amd = "Advanced Micro Devices, Inc."
	for name, want := range map[string]string{
		"AMD Radeon(TM) Graphics":              "Integrated",
		"AMD Radeon Graphics":                  "Integrated",
		"AMD Radeon(TM) Vega 8 Graphics":       "Integrated",
		"AMD Radeon(TM) RX Vega 11 Graphics":   "Integrated",
		"AMD Radeon(TM) R7 Graphics":           "Integrated",
		"AMD Radeon 780M Graphics":             "Integrated",
		"AMD Radeon(TM) 890M Graphics":         "Integrated",
		"AMD Radeon 610M":                      "Integrated",
		"AMD Radeon(TM) 8060S Graphics":        "Integrated",
		"AMD Radeon RX 6600 XT":                "Discrete",
		"AMD Radeon RX 7600M XT":               "Discrete",
		"Radeon RX Vega 64":                    "Discrete",
		"Radeon RX Vega M GH Graphics":         "Discrete",
		"AMD Radeon Pro W5500":                 "Discrete",
		"AMD Radeon PRO W6600 Graphics":        "Discrete",
		"AMD Radeon HD 7670M":                  "Discrete",
		"AMD Radeon R7 200 Series":             "Discrete",
		"AMD Radeon(TM) R5 M330":               "Discrete",
		"AMD FirePro W4100 (FireGL V) Adapter": "Discrete",
	} {
		if got := windowsGPUArchitecture(0, amd, name); got != want {
			t.Errorf("%q = %q, want %q", name, got, want)
		}
	}
	// The name wins over a memory type of VRAM, which APUs may report.
	if got := windowsGPUArchitecture(3, amd, "AMD Radeon(TM) Graphics"); got != "Integrated" {
		t.Errorf("APU with VideoMemoryType 3 = %q", got)
	}
	// "Corporation" contains "ati".
	if got := windowsGPUArchitecture(0, "Microsoft Corporation", "Microsoft Basic Display Adapter"); got != "Unknown" {
		t.Errorf("Microsoft Basic Display Adapter = %q, want Unknown", got)
	}
}
