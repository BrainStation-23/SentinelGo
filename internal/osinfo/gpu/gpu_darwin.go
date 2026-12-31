package gpu

import (
	"encoding/json"

	"sentinelgo/internal/osinfo/shared"
)

// darwinRunCommand is the command runner used by this file. It is a variable
// only so tests can substitute canned system_profiler output.
var darwinRunCommand = shared.RunCommand

func getGPUs() []shared.GPU {
	var gpus []shared.GPU

	output, err := darwinRunCommand("system_profiler", "SPDisplaysDataType", "-json")
	if err != nil {
		return gpus
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return gpus
	}
	displaysRaw, ok := result["SPDisplaysDataType"]
	if !ok {
		return gpus
	}
	displays, ok := displaysRaw.([]any)
	if !ok {
		return gpus
	}

	for _, d := range displays {
		if g, ok := parseDarwinDisplay(d); ok {
			gpus = append(gpus, g)
		}
	}
	return gpus
}
