package system

import (
	"os"
	"strings"
)

// Serial sources: where the device serial in the inventory came from (#610).
// The console matches devices to assets by serial, so it needs to tell a
// real hardware serial from the fallbacks (hostname, machine-id).
const (
	SerialSourceBIOS          = "bios"           // Windows Win32_BIOS.SerialNumber
	SerialSourceSystemProduct = "system_product" // Windows Win32_ComputerSystemProduct.IdentifyingNumber
	SerialSourceBaseboard     = "baseboard"      // Windows Win32_BaseBoard.SerialNumber
	SerialSourceDMIProduct    = "dmi_product"    // Linux /sys/class/dmi/id/product_serial
	SerialSourceDMIChassis    = "dmi_chassis"    // Linux /sys/class/dmi/id/chassis_serial
	SerialSourceDMIBoard      = "dmi_board"      // Linux /sys/class/dmi/id/board_serial
	SerialSourceDmidecode     = "dmidecode"      // Linux dmidecode -s system-serial-number
	SerialSourceMachineID     = "machine_id"     // Linux /etc/machine-id: not a hardware serial
	SerialSourceSPHardware    = "sp_hardware"    // macOS system_profiler SPHardwareDataType
	SerialSourceIoreg         = "ioreg"          // macOS IOPlatformSerialNumber
	SerialSourceHostname      = "hostname"       // no serial found: the hostname stands in
)

// placeholderSerials are values firmware ships in SMBIOS serial and asset
// tag fields instead of a real value, compared case-insensitively. A value
// made only of zeros is a placeholder too (see IsPlaceholderSerial).
var placeholderSerials = map[string]bool{
	"to be filled by o.e.m.":   true,
	"to be filled by oem":      true,
	"default string":           true,
	"system serial number":     true,
	"chassis serial number":    true,
	"base board serial number": true,
	"not specified":            true,
	"not applicable":           true,
	"not available":            true,
	"no asset tag":             true,
	"no asset information":     true,
	"asset-1234567890":         true,
	"0123456789":               true,
	"123456789":                true,
	"none":                     true,
	"n/a":                      true,
	"na":                       true,
	"unknown":                  true,
	"invalid":                  true,
	"empty":                    true,
	"oem":                      true,
	"xxxxxxxxxx":               true,
}

// IsPlaceholderSerial reports whether v is empty or a value firmware uses
// instead of a real serial or asset tag ("Default string", "To Be Filled By
// O.E.M.", "No Asset Tag", all zeros, ...).
func IsPlaceholderSerial(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if placeholderSerials[strings.ToLower(v)] {
		return true
	}
	return strings.Trim(v, "0 -.") == ""
}

// cleanIdentifier returns v trimmed, or "" when it is a placeholder.
func cleanIdentifier(v string) string {
	if IsPlaceholderSerial(v) {
		return ""
	}
	return strings.TrimSpace(v)
}

// serialCandidate is one place to read the device serial from. read
// returns the raw value; an error or a placeholder moves on to the next.
type serialCandidate struct {
	source string
	read   func() (string, error)
}

// hostnameFunc is the last resort when no candidate has a serial;
// swapped in tests.
var hostnameFunc = os.Hostname

// pickSerial returns the first usable serial from cands and its source,
// falling back to the hostname with source "hostname".
func pickSerial(cands []serialCandidate) (serial, source string) {
	for _, c := range cands {
		v, err := c.read()
		if err != nil {
			continue
		}
		if v = cleanIdentifier(v); v != "" {
			return v, c.source
		}
	}
	h, _ := hostnameFunc()
	return h, SerialSourceHostname
}

// firstRealIdentifier returns the first line of out that isn't a
// placeholder, trimmed, or "".
func firstRealIdentifier(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if v := cleanIdentifier(line); v != "" {
			return v
		}
	}
	return ""
}
