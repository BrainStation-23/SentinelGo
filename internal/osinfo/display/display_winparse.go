package display

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// Parser for windowsMonitorModeQuery. No OS suffix so it is tested everywhere;
// display_windows.go runs the query.

// monitorMode is a resolution ("2560x1440", "" when unknown) and refresh
// rate in Hz (0 when unknown).
type monitorMode struct {
	resolution  string
	refreshRate float64
}

// modeForMonitor picks a monitor's mode. Win32_VideoController has one current
// mode per GPU, not per monitor, so it is right only for a single monitor;
// with more, each gets its own preferred mode, or none when that couldn't be
// read (#731).
func modeForMonitor(monitors int, current monitorMode, preferred map[string]monitorMode, instance string) monitorMode {
	if monitors == 1 {
		return current
	}
	return preferred[instance]
}

// parseWindowsMonitorModes reads windowsMonitorModeQuery's output into a map
// keyed by the monitor's WMI InstanceName; nil when it isn't the expected
// JSON.
func parseWindowsMonitorModes(out string) map[string]monitorMode {
	var rows []struct {
		InstanceName string `json:"InstanceName"`
		Width        uint32 `json:"Width"`
		Height       uint32 `json:"Height"`
		RateNum      uint32 `json:"RateNum"`
		RateDen      uint32 `json:"RateDen"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &rows) != nil {
		return nil
	}
	modes := make(map[string]monitorMode, len(rows))
	for _, r := range rows {
		m := monitorMode{resolution: formatResolution(r.Width, r.Height)}
		if r.RateDen > 0 {
			m.refreshRate = math.Round(float64(r.RateNum)/float64(r.RateDen)*100) / 100
		}
		modes[r.InstanceName] = m
	}
	return modes
}

// formatResolution returns "WxH" or empty string if either dimension is zero.
func formatResolution(width, height uint32) string {
	if width == 0 || height == 0 {
		return ""
	}
	return fmt.Sprintf("%dx%d", width, height)
}
