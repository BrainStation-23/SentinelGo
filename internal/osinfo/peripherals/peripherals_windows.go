package peripherals

import (
	"encoding/json"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// runPowerShell is a variable so tests can make the command fail.
var runPowerShell = shared.RunPowerShell

// parseVendorProductFromHardwareID extracts USB VID and PID from a PnP hardware ID
// string such as "USB\VID_046D&PID_C52B&REV_2201". Returns empty strings when the ID
// is not a USB path or does not contain the expected tokens.
func parseVendorProductFromHardwareID(hwid string) (vendorID, productID string) {
	if !strings.Contains(hwid, "VID_") {
		return "", ""
	}
	if idx := strings.Index(hwid, "VID_"); idx >= 0 {
		rest := hwid[idx+4:]
		end := strings.IndexAny(rest, "&\\ ")
		if end < 0 {
			end = len(rest)
		}
		vendorID = rest[:end]
	}
	if idx := strings.Index(hwid, "PID_"); idx >= 0 {
		rest := hwid[idx+4:]
		end := strings.IndexAny(rest, "&\\ ")
		if end < 0 {
			end = len(rest)
		}
		productID = rest[:end]
	}
	return vendorID, productID
}

// usbSerialFromInstanceID returns the device serial in a USB PnP instance
// ID, USB\VID_xxxx&PID_xxxx\<serial> (#611). A last segment with "&" is
// an id Windows made up from the port for a device without a serial
// (5&2A5E3F1&0&2), so it gives "". Only USB\ ids carry the device's own
// serial; HID\, BTHENUM\ and the like are always generated.
func usbSerialFromInstanceID(id string) string {
	parts := strings.Split(id, `\`)
	if len(parts) != 3 || !strings.EqualFold(parts[0], "USB") || !strings.Contains(strings.ToUpper(parts[1]), "VID_") {
		return ""
	}
	serial := strings.TrimSpace(parts[2])
	if serial == "" || strings.Contains(serial, "&") {
		return ""
	}
	return serial
}

// parsePnpDevices converts raw PnP JSON items into PeripheralDevice entries,
// filtering out USB infrastructure that is always present regardless of whether
// an external device is plugged in (root hubs, host controllers, composite
// device parents, and generic hub nodes).
func parsePnpDevices(items []map[string]any) []shared.PeripheralDevice {
	var peripherals []shared.PeripheralDevice
	for _, item := range items {
		p := shared.PeripheralDevice{}
		if v, ok := item["Type"].(string); ok {
			p.Type = v
		}
		if v, ok := item["Description"].(string); ok {
			p.Description = v
		}
		if v, ok := item["Manufacturer"].(string); ok {
			p.Manufacturer = v
		}
		if v, ok := item["HardwareID"].(string); ok && v != "" {
			p.VendorID, p.ProductID = parseVendorProductFromHardwareID(v)
		}
		if v, ok := item["InstanceId"].(string); ok {
			p.SerialNumber = usbSerialFromInstanceID(v)
		}
		p.ConnectionType = "USB"
		p.Status = "Connected"
		if p.Description == "" {
			continue
		}
		// Skip USB infrastructure — these nodes are always "OK" in PnP even when
		// no external device is attached, so they are not actual peripherals.
		descLow := strings.ToLower(p.Description)
		if strings.Contains(descLow, "root hub") ||
			strings.Contains(descLow, "host controller") ||
			strings.Contains(descLow, "composite device") ||
			strings.HasSuffix(descLow, " hub") ||
			descLow == "usb hub" {
			continue
		}
		peripherals = append(peripherals, p)
	}
	return peripherals
}

// pnpDeviceQuery lists input/USB/audio/Bluetooth PnP devices. HardwareID is a
// string[] in WMI/PnP; take the first element in PowerShell so ConvertTo-Json
// emits a string rather than an array.
const pnpDeviceQuery = `Get-PnpDevice | Where-Object {$_.Class -in @('Keyboard','Mouse','USB','HIDClass','Media','Bluetooth') -and $_.Status -eq 'OK'} | ` +
	`Select-Object @{N='Type';E={if($_.Class -eq 'Mouse'){'Mouse or other pointing device'} elseif($_.Class -eq 'Keyboard'){'Keyboard'} elseif($_.Class -eq 'HIDClass'){'HID Device'} elseif($_.Class -eq 'Media'){'Audio Device'} elseif($_.Class -eq 'Bluetooth'){'Bluetooth Device'} else {'USB Device'}}}, ` +
	`@{N='Description';E={$_.FriendlyName}}, Manufacturer, ` +
	`@{N='HardwareID';E={if($_.HardwareID){$_.HardwareID[0]}else{''}}}, InstanceId | ConvertTo-Json -Depth 2`

// soundDeviceQuery lists built-in sound devices via WMI.
const soundDeviceQuery = `Get-WmiObject Win32_SoundDevice | Select-Object Name, Manufacturer | ConvertTo-Json -Depth 2`

func getPeripherals() []shared.PeripheralDevice {
	var peripherals []shared.PeripheralDevice

	if output, err := runPowerShell(pnpDeviceQuery); err == nil {
		peripherals = append(peripherals, parsePnpDevices(decodePowerShellJSONItems(output))...)
	}

	if output, err := runPowerShell(soundDeviceQuery); err == nil {
		peripherals = append(peripherals, parseSoundDeviceItems(decodePowerShellJSONItems(output))...)
	}

	return peripherals
}

// decodePowerShellJSONItems parses ConvertTo-Json output into a slice of
// items. PowerShell emits a single object (not wrapped in an array) when
// there is exactly one result, so a failed array decode falls back to
// decoding a single object and wrapping it. Blank input or output that
// matches neither shape yields nil.
func decodePowerShellJSONItems(output string) []map[string]any {
	output = strings.TrimSpace(output)
	if output == "" {
		return nil
	}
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

// parseSoundDeviceItems converts raw Win32_SoundDevice JSON items into
// PeripheralDevice entries, skipping any without a name.
func parseSoundDeviceItems(items []map[string]any) []shared.PeripheralDevice {
	var peripherals []shared.PeripheralDevice
	for _, item := range items {
		p := shared.PeripheralDevice{
			Type:           "Audio Device",
			ConnectionType: "Built-in Audio",
			IsBuiltIn:      true,
			Status:         "Connected",
		}
		if v, ok := item["Name"].(string); ok {
			p.Description = v
		}
		if v, ok := item["Manufacturer"].(string); ok {
			p.Manufacturer = v
		}
		if p.Description != "" {
			peripherals = append(peripherals, p)
		}
	}
	return peripherals
}
