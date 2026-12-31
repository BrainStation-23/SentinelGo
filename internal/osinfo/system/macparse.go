package system

// macOS system_profiler and ioreg parsers. No OS suffix so they are tested
// everywhere; system_darwin.go calls them.

import "strings"

// firstDarwinHardwareItem returns the first entry of system_profiler's
// SPHardwareDataType array from an already-unmarshaled JSON result.
func firstDarwinHardwareItem(result map[string]any) (map[string]any, bool) {
	hardwareRaw, ok := result["SPHardwareDataType"]
	if !ok {
		return nil, false
	}
	hardwareArr, ok := hardwareRaw.([]any)
	if !ok || len(hardwareArr) == 0 {
		return nil, false
	}
	hardware, ok := hardwareArr[0].(map[string]any)
	return hardware, ok
}

// serialFromIoregLine extracts the IOPlatformSerialNumber value from a single
// ioreg -l output line, if present.
func serialFromIoregLine(line string) (string, bool) {
	if !strings.Contains(line, "IOPlatformSerialNumber") {
		return "", false
	}
	parts := strings.Split(line, `"`)
	for i, part := range parts {
		if part == "IOPlatformSerialNumber" && i+2 < len(parts) {
			return parts[i+2], true
		}
	}
	return "", false
}

// batteryStatusFromProfilerOutput scans system_profiler output line by line
// for a BatteryStatus/State of Charge field.
func batteryStatusFromProfilerOutput(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		if status, ok := batteryStatusFromLine(line); ok {
			return status, true
		}
	}
	return "", false
}

// batteryStatusFromLine extracts the value of a "BatteryStatus" or
// "State of Charge" JSON line, if present and non-empty.
func batteryStatusFromLine(line string) (string, bool) {
	if !strings.Contains(line, "BatteryStatus") && !strings.Contains(line, "State of Charge") {
		return "", false
	}
	parts := strings.Split(line, ":")
	if len(parts) < 2 {
		return "", false
	}
	status := strings.Trim(strings.TrimSpace(parts[1]), `",`)
	return status, status != ""
}
