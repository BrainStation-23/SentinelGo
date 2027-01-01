//go:build windows

package display

import (
	"crypto/md5"
	"fmt"
	"strings"

	"github.com/yusufpapurcu/wmi"

	"sentinelgo/internal/osinfo/shared"
)

type wmiMonitorID struct {
	InstanceName      string
	ManufacturerName  []int32
	UserFriendlyName  []int32
	SerialNumberID    []int32
	YearOfManufacture int32
	Active            bool
}

type wmiMonitorConnectionParams struct {
	InstanceName          string
	VideoOutputTechnology uint32
	Active                bool
}

type win32VideoController struct {
	CurrentHorizontalResolution uint32
	CurrentVerticalResolution   uint32
	CurrentRefreshRate          uint32
}

// windowsMonitorModeQuery reads each monitor's preferred mode: its native
// resolution, which Windows uses unless the user picked another one. The
// mode in use can't be read per monitor from here: the display APIs answer
// only in a signed-in user's session, and the agent runs as a service.
const windowsMonitorModeQuery = `ConvertTo-Json -Compress -Depth 3 -InputObject @(` +
	`Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorListedSupportedSourceModes -ErrorAction Stop | ForEach-Object {` +
	`$m=@($_.MonitorSourceModes)[$_.PreferredMonitorSourceModeIndex]; if ($m) { [PSCustomObject]@{InstanceName=[string]$_.InstanceName;` +
	`Width=[uint32]$m.HorizontalActivePixels;Height=[uint32]$m.VerticalActivePixels;` +
	`RateNum=[uint32]$m.VerticalRefreshRateNumerator;RateDen=[uint32]$m.VerticalRefreshRateDenominator} } })`

// runPowerShell is a variable so tests can make the query fail.
var runPowerShell = shared.RunPowerShell

func getDisplays() (displays []shared.Display) {
	defer func() {
		if recover() != nil {
			displays = nil
		}
	}()

	var monitors []wmiMonitorID
	if err := wmi.QueryNamespace("SELECT * FROM WmiMonitorID", &monitors, `root\wmi`); err != nil || len(monitors) == 0 {
		return nil
	}

	var connParams []wmiMonitorConnectionParams
	_ = wmi.QueryNamespace("SELECT * FROM WmiMonitorConnectionParams", &connParams, `root\wmi`)
	connByInstance := connectionParamsByInstance(connParams)

	var controllers []win32VideoController
	_ = wmi.Query(
		"SELECT CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate FROM Win32_VideoController",
		&controllers,
	)
	refreshRate, activeResolution := activeVideoMode(controllers)

	var modes map[string]monitorMode
	if len(monitors) > 1 {
		if out, err := runPowerShell(windowsMonitorModeQuery); err == nil {
			modes = parseWindowsMonitorModes(out)
		}
	}

	displays = make([]shared.Display, 0, len(monitors))
	for i, m := range monitors {
		mode := modeForMonitor(len(monitors), monitorMode{activeResolution, refreshRate}, modes, m.InstanceName)
		displays = append(displays, buildWindowsDisplay(i, m, connByInstance, mode))
	}
	return displays
}

// connectionParamsByInstance indexes WmiMonitorConnectionParams by
// InstanceName for O(1) lookup against a WmiMonitorID entry.
func connectionParamsByInstance(connParams []wmiMonitorConnectionParams) map[string]wmiMonitorConnectionParams {
	connByInstance := make(map[string]wmiMonitorConnectionParams, len(connParams))
	for _, c := range connParams {
		connByInstance[c.InstanceName] = c
	}
	return connByInstance
}

// activeVideoMode returns the refresh rate and resolution reported by the
// first Win32_VideoController with an active (non-zero) horizontal resolution.
func activeVideoMode(controllers []win32VideoController) (refreshRate float64, resolution string) {
	for _, c := range controllers {
		if c.CurrentHorizontalResolution > 0 {
			return float64(c.CurrentRefreshRate), formatResolution(c.CurrentHorizontalResolution, c.CurrentVerticalResolution)
		}
	}
	return 0, ""
}

// buildWindowsDisplay assembles a shared.Display from one WmiMonitorID entry,
// enriched with its connection type and video mode.
func buildWindowsDisplay(
	i int,
	m wmiMonitorID,
	connByInstance map[string]wmiMonitorConnectionParams,
	mode monitorMode,
) shared.Display {
	manufacturer := wmiByteArrayToString(m.ManufacturerName)
	model := wmiByteArrayToString(m.UserFriendlyName)
	serial, synthetic := monitorSerial(m.SerialNumberID, m.InstanceName)

	connType := videoOutputTechToString(connByInstance[m.InstanceName].VideoOutputTechnology)

	d := shared.Display{
		Description:     windowsDisplayDescription(model, connType, i),
		Manufacturer:    manufacturer,
		Model:           model,
		SerialNumber:    serial,
		SerialSynthetic: synthetic,
		Year:            int(m.YearOfManufacture),
		RefreshRate:     mode.refreshRate,
		ConnectionType:  connType,
		Resolution:      mode.resolution,
	}
	if model != "" {
		if size := shared.ParseDisplaySizeFromName(model); size > 0 {
			d.Size = size
		}
	}
	return d
}

// windowsDisplayDescription picks a human-friendly description: the model
// name if known, else the connection type, else a positional fallback.
func windowsDisplayDescription(model, connType string, index int) string {
	if model != "" {
		return model
	}
	if connType != "" && connType != "Unknown" {
		return connType
	}
	return fmt.Sprintf("Display %d", index+1)
}

// wmiByteArrayToString converts a WMI null-terminated int32 array (COM returns VT_I4
// elements for WmiMonitorID byte arrays) to a trimmed Go string.
func wmiByteArrayToString(b []int32) string {
	var sb strings.Builder
	for _, c := range b {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return strings.TrimSpace(sb.String())
}

// monitorSerial returns the monitor's reported serial or, when it reports
// none ("" or "0"), the instanceSerial stand-in with synthetic = true so the
// console doesn't match it as a real serial (#610).
func monitorSerial(serialID []int32, instanceName string) (serial string, synthetic bool) {
	serial = wmiByteArrayToString(serialID)
	if serial == "" || serial == "0" {
		return instanceSerial(instanceName), true
	}
	return serial, false
}

// instanceSerial derives a stable 16-char serial from the WMI InstanceName
// when the monitor does not report one.
func instanceSerial(instanceName string) string {
	h := md5.Sum([]byte(instanceName))
	s := fmt.Sprintf("%X", h)
	if len(s) > 16 {
		s = s[:16]
	}
	return s
}

// videoOutputTechToString maps WmiMonitorConnectionParams.VideoOutputTechnology
// to a human-readable string. Values follow the D3DKMDT_VIDEO_OUTPUT_TECHNOLOGY enum.
func videoOutputTechToString(tech uint32) string {
	switch tech {
	case 0xFFFFFFFE: // -2 as int32 — Uninitialized
		return "Uninitialized"
	case 0xFFFFFFFF: // -1 as int32 — Other
		return "Other"
	case 0:
		return "VGA"
	case 1:
		return "S-Video"
	case 2:
		return "Composite Video"
	case 3:
		return "Component Video"
	case 4:
		return "DVI"
	case 5:
		return "HDMI"
	case 6:
		return "LVDS"
	case 8:
		return "D-Jpn"
	case 9:
		return "SDI"
	case 10:
		return "DisplayPort"
	case 11:
		return "DisplayPort Embedded"
	case 12:
		return "UDI External"
	case 13:
		return "UDI Embedded"
	case 14:
		return "SDTV Dongle"
	case 15:
		return "Miracast"
	case 0x80000000: // internal panel (laptops, all-in-ones)
		return "Internal"
	default:
		return "Unknown"
	}
}
