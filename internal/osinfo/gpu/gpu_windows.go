package gpu

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// formatVRAMBytes converts a raw VRAM byte count from Win32_VideoController.AdapterRAM
// to a human-readable string. AdapterRAM is a uint32 WMI field, so values ≥ 4 GB overflow
// and are returned near the uint32 ceiling instead of their true size.
func formatVRAMBytes(bytes int64) string {
	const uint32Near4GB = 4*1024*1024*1024 - 1024*1024
	switch {
	case bytes >= uint32Near4GB:
		return ">= 4 GB"
	case bytes >= 1024*1024*1024:
		return strconv.FormatInt(bytes/(1024*1024*1024), 10) + " GB"
	case bytes >= 1024*1024:
		return strconv.FormatInt(bytes/(1024*1024), 10) + " MB"
	default:
		return strconv.FormatInt(bytes/1024, 10) + " KB"
	}
}

// windowsGPUArchitecture returns "Discrete" or "Integrated" from WMI VideoMemoryType
// (3=VRAM/discrete, 4=DRAM/integrated), falling back to manufacturer name heuristics
// when VideoMemoryType is absent or ambiguous (1=Other, 2=Unknown).
func windowsGPUArchitecture(vmt int, manufacturer string) string {
	switch vmt {
	case 3:
		return "Discrete"
	case 4:
		return "Integrated"
	}
	mLow := strings.ToLower(manufacturer)
	switch {
	case strings.Contains(mLow, "intel"), strings.Contains(mLow, "apple"):
		return "Integrated"
	case strings.Contains(mLow, "nvidia"),
		strings.Contains(mLow, "amd"),
		strings.Contains(mLow, "ati"),
		strings.Contains(mLow, "advanced micro"):
		return "Discrete"
	}
	return "Unknown"
}

// newUnknownWindowsGPU returns a GPU pre-populated with the same "Unknown"
// placeholders used before any WMI fields are applied.
func newUnknownWindowsGPU() shared.GPU {
	return shared.GPU{
		Name:          "Unknown",
		Manufacturer:  "Unknown",
		Architecture:  "Unknown",
		Chipset:       "Unknown",
		DedicatedVRAM: "Unknown",
		SharedVRAM:    "Unknown",
		DriverVersion: "Unknown",
		DriverDate:    "Unknown",
		HardwareID:    "Unknown",
		CurrentStatus: "Unknown",
	}
}

// parseWindowsGPUJSON decodes the ConvertTo-Json output from
// Get-CimInstance Win32_VideoController, which PowerShell serializes as a
// single object (not an array) when there's exactly one video controller.
func parseWindowsGPUJSON(output string) []map[string]any {
	var arr []map[string]any
	if json.Unmarshal([]byte(output), &arr) == nil {
		return arr
	}
	var obj map[string]any
	if json.Unmarshal([]byte(output), &obj) == nil {
		return []map[string]any{obj}
	}
	return nil
}

// applyWindowsGPUStringFields copies the plain string/status fields from a
// WMI Win32_VideoController record onto g.
// PNPDeviceID is the correct per-adapter hardware identifier.
// Status is the WMI device health string ("OK", "Error", "Degraded", etc.).
func applyWindowsGPUStringFields(g *shared.GPU, item map[string]any) {
	if v, ok := item["Name"].(string); ok {
		g.Name = v
	}
	if v, ok := item["AdapterCompatibility"].(string); ok {
		g.Manufacturer = v
	}
	if v, ok := item["VideoProcessor"].(string); ok {
		g.Chipset = v
	}
	if v, ok := item["DriverVersion"].(string); ok {
		g.DriverVersion = v
	}
	if v, ok := item["DriverDate"].(string); ok {
		g.DriverDate = v
	}
	if v, ok := item["PNPDeviceID"].(string); ok {
		g.HardwareID = v
		_, g.SubsystemID = pnpIDs(v)
	}
	if v, ok := item["Status"].(string); ok && v != "" {
		g.CurrentStatus = v
	}
}

// applyWindowsGPUVRAM sets Dedicated/SharedVRAM from AdapterRAM, which is a
// uint32 WMI field capped at ~4 GB and may underreport high-VRAM GPUs.
func applyWindowsGPUVRAM(g *shared.GPU, item map[string]any) {
	raw, _ := item["AdapterRAM"].(float64)
	v, ok := shared.JSONUint64(raw)
	if !ok || v == 0 {
		if g.Architecture == "Integrated" {
			g.SharedVRAM = "Shared (dynamic)"
		}
		return
	}
	// AdapterRAM is a uint32 WMI field, so anything above that range is
	// malformed; formatVRAMBytes reports it as ">= 4 GB" either way.
	vramStr := formatVRAMBytes(int64(min(v, math.MaxUint32)))
	if g.Architecture == "Integrated" {
		g.SharedVRAM = vramStr
	} else {
		g.DedicatedVRAM = vramStr
	}
}

// parseWindowsGPUItem converts one Win32_VideoController JSON record into a GPU.
func parseWindowsGPUItem(item map[string]any) shared.GPU {
	g := newUnknownWindowsGPU()
	applyWindowsGPUStringFields(&g, item)

	// VideoMemoryType: 3=VRAM (dedicated/discrete), 4=DRAM (shared/integrated).
	var vmt int
	if v, ok := item["VideoMemoryType"].(float64); ok {
		vmt, _ = shared.JSONInt(v)
	}
	g.Architecture = windowsGPUArchitecture(vmt, g.Manufacturer)

	applyWindowsGPUVRAM(&g, item)
	return g
}

func getGPUs() []shared.GPU {
	var gpus []shared.GPU

	output, err := shared.RunPowerShell(
		"Get-CimInstance Win32_VideoController | Select-Object Name,AdapterCompatibility,DriverVersion," +
			"@{n='DriverDate';e={if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}else{''}}}," +
			"VideoProcessor,AdapterRAM,PNPDeviceID,VideoMemoryType,Status | ConvertTo-Json")
	if err != nil {
		return gpus
	}

	output = strings.TrimSpace(output)
	for _, item := range parseWindowsGPUJSON(output) {
		g := parseWindowsGPUItem(item)
		if g.Name != "Unknown" {
			gpus = append(gpus, g)
		}
	}
	applyNvidiaSerials(gpus)
	return gpus
}

// applyNvidiaSerials fills NVIDIA GPUs' serials from nvidia-smi, which the
// NVIDIA driver installs in System32. Skipped without an NVIDIA GPU or
// nvidia-smi.
func applyNvidiaSerials(gpus []shared.GPU) {
	hasNvidia := false
	for _, g := range gpus {
		dev, _ := pnpIDs(g.HardwareID)
		hasNvidia = hasNvidia || strings.HasSuffix(dev, "10DE")
	}
	if !hasNvidia {
		return
	}
	out, err := shared.RunCommand("nvidia-smi", nvidiaSerialQuery...)
	if err != nil {
		return
	}
	applyNvidiaSerialsByPCIID(gpus, parseNvidiaSerials(out))
}
