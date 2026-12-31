package gpu

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func TestGetGPUs_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	gpus := Get()
	if len(gpus) == 0 {
		t.Fatal("Get() returned no GPUs")
	}
	for i, g := range gpus {
		if g.Name == "" || g.Name == "Unknown" {
			t.Errorf("GPU[%d].Name is empty or Unknown", i)
		}
		t.Logf("gpu[%d]: name=%q manufacturer=%q arch=%q vram=%q status=%q",
			i, g.Name, g.Manufacturer, g.Architecture, g.DedicatedVRAM, g.CurrentStatus)
	}
}

// stubDarwinGPUCommand replaces darwinRunCommand for the duration of the test.
// Commands are keyed by "name arg1 arg2 ..."; keys in failing return an error,
// keys in responses return their output, anything else fails as unexpected.
// The returned pointer records every command that was run.
func stubDarwinGPUCommand(t *testing.T, responses map[string]string, failing map[string]bool) *[]string {
	t.Helper()
	orig := darwinRunCommand
	var calls []string
	darwinRunCommand = func(name string, args ...string) (string, error) {
		key := strings.Join(append([]string{name}, args...), " ")
		calls = append(calls, key)
		if failing[key] {
			return "", errors.New("command failed: " + key)
		}
		if out, ok := responses[key]; ok {
			return out, nil
		}
		return "", errors.New("unexpected command: " + key)
	}
	t.Cleanup(func() { darwinRunCommand = orig })
	return &calls
}

const darwinGPUCmd = "system_profiler SPDisplaysDataType -json"

func TestGetGPUs_DarwinStubbed(t *testing.T) {
	const fixture = `{
  "SPDisplaysDataType" : [
    {
      "_name" : "Intel UHD Graphics 630",
      "spdisplays_vendor" : "Intel (0x8086)",
      "spdisplays_vram_shared" : "1536 MB",
      "spdisplays_vendor_id" : "0x8086",
      "spdisplays_device_id" : "0x3e9b"
    },
    "not-a-display-map",
    {
      "spdisplays_vendor" : "Apple (0x106b)"
    },
    {
      "_name" : "AMD Radeon Pro 5500M",
      "spdisplays_vendor" : "AMD (0x1002)",
      "spdisplays_vram" : "8 GB",
      "spdisplays_vendor_id" : "0x1002",
      "spdisplays_device_id" : "0x7340"
    }
  ]
}`
	calls := stubDarwinGPUCommand(t, map[string]string{darwinGPUCmd: fixture}, nil)

	gpus := Get()

	want := []shared.GPU{
		unknownGPUWith(func(g *shared.GPU) {
			g.Name, g.Chipset = "Intel UHD Graphics 630", "Intel UHD Graphics 630"
			g.Manufacturer, g.Architecture = "Intel", "Integrated"
			g.SharedVRAM = "1536 MB"
			g.HardwareID = "0x8086:0x3e9b"
		}),
		unknownGPUWith(func(g *shared.GPU) {
			g.Name, g.Chipset = "AMD Radeon Pro 5500M", "AMD Radeon Pro 5500M"
			g.Manufacturer, g.Architecture = "AMD", "Discrete"
			g.DedicatedVRAM = "8 GB"
			g.HardwareID = "0x1002:0x7340"
		}),
	}
	if !reflect.DeepEqual(gpus, want) {
		t.Errorf("Get() =\n  %+v\nwant\n  %+v", gpus, want)
	}
	if len(*calls) != 1 || (*calls)[0] != darwinGPUCmd {
		t.Errorf("commands run = %q, want [%q]", *calls, darwinGPUCmd)
	}
}

func TestGetGPUs_DarwinFailureModes(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		cmdFail bool
	}{
		{name: "command fails", cmdFail: true},
		{name: "invalid JSON", output: "system_profiler: not json"},
		{name: "missing SPDisplaysDataType key", output: `{"SPOtherDataType": []}`},
		{name: "SPDisplaysDataType is not an array", output: `{"SPDisplaysDataType": {"_name": "x"}}`},
		{name: "empty display list", output: `{"SPDisplaysDataType": []}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stubDarwinGPUCommand(t,
				map[string]string{darwinGPUCmd: tc.output},
				map[string]bool{darwinGPUCmd: tc.cmdFail})
			if gpus := getGPUs(); len(gpus) != 0 {
				t.Errorf("getGPUs() = %+v, want empty", gpus)
			}
		})
	}
}
