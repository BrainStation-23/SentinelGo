package display

import (
	"encoding/json"

	"sentinelgo/internal/osinfo/shared"
)

// displayRunCommand is a variable so tests can substitute system_profiler output.
var displayRunCommand = shared.RunCommand

func getDisplays() []shared.Display {
	var displays []shared.Display

	output, err := displayRunCommand("system_profiler", "SPDisplaysDataType", "-json")
	if err != nil {
		return displays
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return displays
	}
	displaysRaw, ok := result["SPDisplaysDataType"]
	if !ok {
		return displays
	}
	displaysArr, ok := displaysRaw.([]any)
	if !ok {
		return displays
	}

	for _, entry := range displaysArr {
		gm, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		displays = append(displays, displaysFromGPUEntry(gm)...)
	}
	return displays
}
