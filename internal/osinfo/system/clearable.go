package system

// Battery condition, FQDN and chassis type (#722). Each reader returns nil
// when the value couldn't be read, so the inventory leaves the key out and the
// server keeps the last good value, and a pointer to "" when the device
// answered that there is none (battery removed, domain left), which clears it.
//
// No OS suffix: the readers take command results as parameters, so they are
// tested on every platform.

import (
	"errors"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

const chassisOther = "Other"

// fqdnValue interprets a host name lookup. A bare host name means the device
// is in no domain: "" rather than the host name repeated as an FQDN.
func fqdnValue(output string, err error) *string {
	name := strings.TrimSuffix(strings.TrimSpace(output), ".")
	switch {
	case err != nil || name == "":
		return nil
	case !strings.Contains(name, "."):
		return shared.String("")
	}
	return shared.String(name)
}

// linuxBatteryCondition reads the first internal battery's sysfs status. A
// battery directory that doesn't exist is no battery; any other error is a
// failed read.
func linuxBatteryCondition(read func(path string) (string, error)) *string {
	failed := false
	for _, bat := range []string{"BAT0", "BAT1"} {
		dir := "/sys/class/power_supply/" + bat
		status, err := read(dir + "/status")
		status = strings.TrimSpace(status)
		if err != nil || status == "" {
			failed = failed || !errors.Is(err, fs.ErrNotExist)
			continue
		}
		if capacity, err := read(dir + "/capacity"); err == nil {
			status += " (" + strings.TrimSpace(capacity) + "%)"
		}
		return shared.String(status)
	}
	if failed {
		return nil
	}
	return shared.String("")
}

// windowsBatteryCondition interprets the BatteryStatus codes of
// Win32_Battery, one per line; no line at all is no battery. The query must
// stop on errors, or a failed one would look the same.
func windowsBatteryCondition(output string, err error) *string {
	if err != nil {
		return nil
	}
	codes := strings.Fields(output)
	if len(codes) == 0 {
		return shared.String("")
	}
	if status := parseBatteryStatusCode(codes[0]); status != "" {
		return shared.String(status)
	}
	return shared.String("Unknown")
}

var pmsetBattery = regexp.MustCompile(`(?m)^\s*-InternalBattery.*?(\d+)%`)

// pmsetBatteryCondition interprets `pmset -g batt`, which lists an
// InternalBattery line on a Mac that has one.
func pmsetBatteryCondition(output string, err error) *string {
	switch m := pmsetBattery.FindStringSubmatch(output); {
	case err != nil:
		return nil
	case !strings.Contains(output, "InternalBattery"):
		if !strings.Contains(output, "drawing from") {
			return nil // not pmset's answer
		}
		return shared.String("")
	case strings.Contains(output, "'AC Power'"):
		return shared.String("Charging")
	case m != nil:
		return shared.String("Discharging (" + m[1] + "%)")
	}
	return nil
}

// windowsChassisType interprets Win32_SystemEnclosure's ChassisTypes, e.g.
// "10" or "{3}"; the first enclosure decides.
func windowsChassisType(output string, err error) *string {
	if err != nil {
		return nil
	}
	codes := strings.FieldsFunc(output, func(r rune) bool { return strings.ContainsRune("{}, \t\r\n", r) })
	if len(codes) == 0 {
		return shared.String("")
	}
	n, err := strconv.Atoi(codes[0])
	if err != nil {
		return nil
	}
	if t := parseWindowsChassisCode(n); t != "" {
		return shared.String(t)
	}
	return shared.String(chassisOther)
}

// linuxChassisType reads the DMI chassis type. A machine without DMI (most ARM
// boards, containers) is "Other"; an unreadable file is a failed read.
func linuxChassisType(read func(path string) (string, error)) *string {
	code, err := read("/sys/class/dmi/id/chassis_type")
	product, _ := read("/sys/class/dmi/id/product_name")
	if t := parseLinuxChassisType(code, product); t != "" {
		return shared.String(t)
	}
	if containsVM(strings.ToLower(product)) {
		return shared.String("VM")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return shared.String(chassisOther)
}

// darwinChassisType derives the chassis from the hardware model; "" is a model
// that couldn't be read.
func darwinChassisType(model string) *string {
	if model == "" {
		return nil
	}
	return shared.String(parseDarwinChassisType(model))
}
