package display

import "testing"

func TestFormatResolution(t *testing.T) {
	tests := []struct {
		name   string
		width  uint32
		height uint32
		want   string
	}{
		{"1080p", 1920, 1080, "1920x1080"},
		{"1440p", 2560, 1440, "2560x1440"},
		{"4K", 3840, 2160, "3840x2160"},
		{"zero width", 0, 1080, ""},
		{"zero height", 1920, 0, ""},
		{"both zero", 0, 0, ""},
		{"1200p", 1920, 1200, "1920x1200"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := formatResolution(tc.width, tc.height)
			if got != tc.want {
				t.Errorf("formatResolution(%d, %d) = %q, want %q", tc.width, tc.height, got, tc.want)
			}
		})
	}
}

// Two monitors on one GPU: each gets its own resolution (#731).
func TestWindowsMonitorModes(t *testing.T) {
	const laptop, external = `DISPLAY\SDC4161\4&1a2b&0&UID8388688_0`, `DISPLAY\DELA0B1\5&1c63&0&UID4353_0`
	modes := parseWindowsMonitorModes(`[{"InstanceName":"DISPLAY\\SDC4161\\4&1a2b&0&UID8388688_0","Width":2880,"Height":1800,"RateNum":120000,"RateDen":1001},` +
		`{"InstanceName":"DISPLAY\\DELA0B1\\5&1c63&0&UID4353_0","Width":2560,"Height":1440,"RateNum":60,"RateDen":0}]`)
	current := monitorMode{"1920x1200", 60}
	for _, c := range []struct {
		monitors int
		modes    map[string]monitorMode
		instance string
		want     monitorMode
	}{
		{2, modes, laptop, monitorMode{"2880x1800", 119.88}},
		{2, modes, external, monitorMode{"2560x1440", 0}},
		{2, modes, "other", monitorMode{}},
		{2, nil, laptop, monitorMode{}}, // the query failed: unknown, not the GPU's mode
		{1, nil, laptop, current},
	} {
		if got := modeForMonitor(c.monitors, current, c.modes, c.instance); got != c.want {
			t.Errorf("%d monitors, %q: got %+v, want %+v", c.monitors, c.instance, got, c.want)
		}
	}
	if got := parseWindowsMonitorModes("Get-CimInstance : error"); got != nil {
		t.Errorf("junk: got %+v", got)
	}
}
