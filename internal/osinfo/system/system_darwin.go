package system

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// getHardwareModel returns "" when system_profiler can't be read: the
// hostname isn't a model (#732).
func getHardwareModel() string {
	output, err := runCommand("system_profiler", "SPHardwareDataType", "-json")
	if err != nil {
		return ""
	}
	return parseDarwinHardwareModel(output)
}

func getSerialInfo() (serial, source string) {
	return pickSerial([]serialCandidate{
		{SerialSourceSPHardware, okToErr(serialFromSystemProfiler)},
		{SerialSourceIoreg, okToErr(serialFromIoreg)},
	})
}

// getAssetTag: Macs have no SMBIOS asset tag.
func getAssetTag() string { return "" }

// okToErr adapts a (value, ok) reader to a serialCandidate read func.
func okToErr(f func() (string, bool)) func() (string, error) {
	return func() (string, error) {
		v, ok := f()
		if !ok {
			return "", errNoSerial
		}
		return v, nil
	}
}

var errNoSerial = errors.New("no serial")

// serialFromSystemProfiler reads the hardware serial number from
// system_profiler's SPHardwareDataType JSON output.
func serialFromSystemProfiler() (string, bool) {
	output, err := runCommand("system_profiler", "SPHardwareDataType", "-json")
	if err != nil {
		return "", false
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return "", false
	}
	hardware, ok := firstDarwinHardwareItem(result)
	if !ok {
		return "", false
	}
	serial, ok := hardware["serial_number"].(string)
	return serial, ok
}

// serialFromIoreg reads IOPlatformSerialNumber from "ioreg -l" output, used
// as a fallback when system_profiler doesn't report a serial number.
func serialFromIoreg() (string, bool) {
	output, err := runCommand("ioreg", "-l")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(output, "\n") {
		if serial, ok := serialFromIoregLine(line); ok {
			return serial, true
		}
	}
	return "", false
}

func getBatteryCondition() *string {
	if condition, ok := batteryConditionFromSystemProfiler(); ok {
		return &condition
	}
	return pmsetBatteryCondition(runCommand("pmset", "-g", "batt"))
}

// batteryConditionFromSystemProfiler reads battery status via
// system_profiler's SPPowerDataType, returning ok=false when no battery
// information is reported.
func batteryConditionFromSystemProfiler() (string, bool) {
	output, err := runCommand("system_profiler", "SPPowerDataType", "-json")
	if err != nil || !strings.Contains(output, "BatteryInformation") {
		return "", false
	}
	if status, ok := batteryStatusFromProfilerOutput(output); ok {
		return status, true
	}
	if strings.Contains(output, "AC Power") {
		return "Charging", true
	}
	return "", false
}

func getFQDN() *string { return fqdnValue(runCommand("hostname", "-f")) }

func getChassisType() *string { return darwinChassisType(getHardwareModel()) }

func getOSInformation() shared.OSInformation {
	osInfo := osInfoBase()
	var version, buildVersion string
	if out, err := runCommand("sw_vers", "-productVersion"); err == nil {
		version = strings.TrimSpace(out)
	}
	if out, err := runCommand("sw_vers", "-productName"); err == nil {
		osInfo.OSName = strings.TrimSpace(out)
	}
	if out, err := runCommand("sw_vers", "-buildVersion"); err == nil {
		buildVersion = strings.TrimSpace(out)
	}

	// Combine version and build version into full version string
	if version != "" && buildVersion != "" {
		osInfo.OSVersion = fmt.Sprintf("%s (%s)", version, buildVersion)
	} else if version != "" {
		osInfo.OSVersion = version
	}

	osInfo.OSType = "macOS"
	if osInfo.OSName == "" {
		osInfo.OSName = "darwin"
	}
	return osInfo
}

func getFirmwareInfo() (firmwareType, vendor, version string) {
	firmwareType = "UEFI"
	vendor = "Apple"
	output, err := runCommand("system_profiler", "SPHardwareDataType", "-json")
	if err != nil {
		return
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return
	}
	hwArr, ok := result["SPHardwareDataType"].([]any)
	if !ok || len(hwArr) == 0 {
		return
	}
	hwItem, ok := hwArr[0].(map[string]any)
	if !ok {
		return
	}
	if v, ok := hwItem["boot_rom_version"].(string); ok {
		version = v
	}
	return
}

func getTPMVersion() string {
	output, err := runCommand("system_profiler", "SPiBridgeDataType", "-json")
	if err != nil {
		return ""
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return ""
	}
	if bridgeRaw, ok := result["SPiBridgeDataType"]; ok {
		if bridgeArr, ok := bridgeRaw.([]any); ok && len(bridgeArr) > 0 {
			if bridgeItem, ok := bridgeArr[0].(map[string]any); ok {
				if v, ok := bridgeItem["ibridge_model_name"].(string); ok && v != "" {
					return v
				}
			}
		}
	}
	return ""
}

// getBoard: Macs expose no separate logic-board identity.
func getBoard() *shared.Board { return nil }
