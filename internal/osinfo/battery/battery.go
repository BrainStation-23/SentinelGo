// Package battery reports the internal batteries' identity and wear (#611):
// manufacturer, serial, chemistry, design and full-charge capacity, cycle
// count. The console tracks them as components to detect a swapped battery.
// The parsers are in this file, without an OS suffix, so they are tested on
// every platform; the readers are in battery_<os>.go.
package battery

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
	"sentinelgo/internal/osinfo/system"
)

// Get returns the internal batteries: empty when the machine has none, nil
// when they couldn't be read (the inventory then leaves the key out).
func Get() []shared.Battery { return getBatteries() }

// cleanSerial clears a placeholder serial ("Default string", all zeros).
func cleanSerial(s string) string {
	if system.IsPlaceholderSerial(s) {
		return ""
	}
	return strings.TrimSpace(s)
}

// cleanName trims a manufacturer or chemistry and clears placeholders.
func cleanName(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "unknown", "n/a", "not specified", "default string":
		return ""
	}
	return s
}

// ── Windows ──────────────────────────────────────────────────────────────────

// batteryCapacityRelative is BATTERY_CAPACITY_RELATIVE in
// BatteryStaticData.Capabilities: capacities are relative units, not mWh.
const batteryCapacityRelative = 0x40000000

// batteryUnknownValue is BATTERY_UNKNOWN_CAPACITY / _UNKNOWN_*.
const batteryUnknownValue = 0xFFFFFFFF

// windowsBatteryData is windowsBatteryQuery's output. A nil list is a class
// that couldn't be read.
type windowsBatteryData struct {
	Static []struct {
		InstanceName     string `json:"InstanceName"`
		ManufactureName  string `json:"ManufactureName"`
		SerialNumber     string `json:"SerialNumber"`
		Chemistry        int64  `json:"Chemistry"`
		Capabilities     int64  `json:"Capabilities"`
		DesignedCapacity int64  `json:"DesignedCapacity"`
	} `json:"Static"`
	Full []struct {
		InstanceName        string `json:"InstanceName"`
		FullChargedCapacity int64  `json:"FullChargedCapacity"`
	} `json:"Full"`
	Cycles []struct {
		InstanceName string `json:"InstanceName"`
		CycleCount   int64  `json:"CycleCount"`
	} `json:"Cycles"`
	Win32 []windowsWin32Battery `json:"Win32"`
}

type windowsWin32Battery struct {
	Chemistry          int64 `json:"Chemistry"`
	DesignCapacity     int64 `json:"DesignCapacity"`
	FullChargeCapacity int64 `json:"FullChargeCapacity"`
}

// parseWindowsBatteries joins windowsBatteryQuery's classes by InstanceName,
// leaving out the fields of a class that couldn't be read. No battery in any
// class is an empty list, as long as BatteryStaticData or Win32_Battery was
// read; ok is false when neither was, or the output isn't the expected JSON.
func parseWindowsBatteries(out string) ([]shared.Battery, bool) {
	var raw windowsBatteryData
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &raw); err != nil {
		return nil, false
	}

	bats := []shared.Battery{}
	index := map[string]int{}
	relative := map[string]bool{}
	battery := func(instance string) *shared.Battery {
		i, ok := index[instance]
		if !ok {
			i = len(bats)
			index[instance] = i
			bats = append(bats, shared.Battery{})
		}
		return &bats[i]
	}
	for _, r := range raw.Static {
		b := battery(r.InstanceName)
		b.Manufacturer = cleanName(r.ManufactureName)
		b.Serial = cleanSerial(r.SerialNumber)
		b.Chemistry = windowsChemistry(r.Chemistry)
		relative[r.InstanceName] = r.Capabilities&batteryCapacityRelative != 0
		if !relative[r.InstanceName] {
			b.DesignCapacityMWh = windowsValue(r.DesignedCapacity)
		}
	}
	for _, r := range raw.Full {
		b := battery(r.InstanceName)
		if rel, known := relative[r.InstanceName]; !rel && (known || r.FullChargedCapacity > maxRelativeCapacity) {
			b.FullChargeCapacityMWh = windowsValue(r.FullChargedCapacity)
		}
	}
	for _, r := range raw.Cycles {
		battery(r.InstanceName).CycleCount = windowsValue(r.CycleCount)
	}

	bats = addWin32Batteries(bats, raw)
	if len(bats) == 0 && raw.Static == nil && raw.Win32 == nil {
		return nil, false
	}
	return bats, true
}

// addWin32Batteries uses Win32_Battery for what the root\wmi classes didn't
// give: every battery when they have none, else the missing fields.
func addWin32Batteries(bats []shared.Battery, raw windowsBatteryData) []shared.Battery {
	switch {
	case len(bats) == 0:
		for _, w := range raw.Win32 {
			var b shared.Battery
			fillFromWin32(&b, w)
			bats = append(bats, b)
		}
	case raw.Static == nil && len(bats) == 1 && len(raw.Win32) == 1:
		// Win32_Battery has no InstanceName, so it is matched only when
		// there is one battery.
		fillFromWin32(&bats[0], raw.Win32[0])
	}
	return bats
}

// maxRelativeCapacity is the largest capacity a battery that reports in
// relative units (percent) can have. When BatteryStaticData, which says the
// unit, wasn't read, a value up to it isn't taken for mWh.
const maxRelativeCapacity = 100

// fillFromWin32 fills the fields b is missing from Win32_Battery, which has
// no manufacturer or serial.
func fillFromWin32(b *shared.Battery, w windowsWin32Battery) {
	if b.Chemistry == "" {
		b.Chemistry = win32Chemistry(w.Chemistry)
	}
	if b.DesignCapacityMWh == 0 && w.DesignCapacity > maxRelativeCapacity {
		b.DesignCapacityMWh = windowsValue(w.DesignCapacity)
	}
	if b.FullChargeCapacityMWh == 0 && w.FullChargeCapacity > maxRelativeCapacity {
		b.FullChargeCapacityMWh = windowsValue(w.FullChargeCapacity)
	}
}

// win32Chemistry maps Win32_Battery.Chemistry to the names BatteryStaticData
// uses.
func win32Chemistry(v int64) string {
	switch v {
	case 3:
		return "PbAc"
	case 4:
		return "NiCd"
	case 5:
		return "NiMH"
	case 6:
		return "LION"
	case 8:
		return "LiP"
	}
	return ""
}

// windowsValue maps the "unknown" sentinel and negatives to 0.
func windowsValue(v int64) int64 {
	if v <= 0 || v >= batteryUnknownValue {
		return 0
	}
	return v
}

// windowsChemistry decodes BatteryStaticData.Chemistry: four ASCII bytes,
// least significant first ("LION", "PbAc", "NiMH", "LiP ").
func windowsChemistry(v int64) string {
	if v <= 0 || v > math.MaxUint32 {
		return ""
	}
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], uint32(v))
	var sb strings.Builder
	for _, c := range raw {
		if c == 0 {
			break
		}
		if c < 0x20 || c > 0x7e {
			return ""
		}
		sb.WriteByte(c)
	}
	return cleanName(sb.String())
}

// ── Linux ────────────────────────────────────────────────────────────────────

// readLinuxBatteries lists the batteries under root
// (/sys/class/power_supply). Batteries of devices (a wireless mouse, scope
// "Device") aren't the machine's and are skipped. No root at all is a
// machine without power supplies; ok is false when root can't be read.
func readLinuxBatteries(root string) ([]shared.Battery, bool) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return []shared.Battery{}, true
	}
	if err != nil {
		return nil, false
	}
	bats := []shared.Battery{}
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		read := func(name string) string {
			b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed sysfs files under the power_supply root
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(b))
		}
		// The type decides whether this is a battery at all: if it can't be
		// read, the list would be wrong, so the collection fails instead.
		typ, err := os.ReadFile(filepath.Join(dir, "type")) // #nosec G304 -- fixed sysfs file under the power_supply root
		if err != nil {
			return nil, false
		}
		if strings.TrimSpace(string(typ)) != "Battery" || strings.EqualFold(read("scope"), "Device") {
			continue
		}
		bats = append(bats, linuxBattery(read))
	}
	return bats, true
}

// linuxBattery builds a Battery from a battery's sysfs attributes.
// energy_* is µWh; charge_* is µAh, converted to mWh only with
// voltage_min_design (µV), as the design voltage doesn't drift.
func linuxBattery(read func(string) string) shared.Battery {
	b := shared.Battery{
		Manufacturer: cleanName(read("manufacturer")),
		Serial:       cleanSerial(read("serial_number")),
		Chemistry:    cleanName(read("technology")),
		CycleCount:   sysfsInt(read("cycle_count")),
	}
	b.DesignCapacityMWh = sysfsInt(read("energy_full_design")) / 1000
	b.FullChargeCapacityMWh = sysfsInt(read("energy_full")) / 1000
	if b.DesignCapacityMWh == 0 && b.FullChargeCapacityMWh == 0 {
		design, full := sysfsInt(read("charge_full_design")), sysfsInt(read("charge_full"))
		b.DesignCapacityMAh, b.FullChargeCapacityMAh = design/1000, full/1000
		if uv := sysfsInt(read("voltage_min_design")); uv > 0 {
			b.DesignCapacityMWh = microAhToMWh(design, uv)
			b.FullChargeCapacityMWh = microAhToMWh(full, uv)
		}
	}
	return b
}

// microAhToMWh multiplies µAh by µV (1e-12 Wh) into mWh, 0 on overflow.
func microAhToMWh(uah, uv int64) int64 {
	if uah <= 0 || uv <= 0 || uah > math.MaxInt64/uv {
		return 0
	}
	return uah * uv / 1e9
}

// sysfsInt parses a non-negative sysfs integer, 0 when absent or invalid.
func sysfsInt(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// ── macOS ────────────────────────────────────────────────────────────────────

// parseMacBatteries reads `ioreg -rn AppleSmartBattery -a`: an array with
// one dict per battery, empty (or no output at all) on a desktop Mac.
// Capacities are mAh. On Apple silicon MaxCapacity is a percentage, so the
// full charge is AppleRawMaxCapacity. Macs don't report the chemistry.
func parseMacBatteries(out string) ([]shared.Battery, bool) {
	if strings.TrimSpace(out) == "" {
		return []shared.Battery{}, true
	}
	plist, ok := shared.PlistFromOutput(out)
	if !ok {
		return nil, false
	}
	arr, ok := plist.([]any)
	if !ok {
		return nil, false
	}
	bats := make([]shared.Battery, 0, len(arr))
	for _, item := range arr {
		d, ok := item.(map[string]any)
		if !ok {
			continue
		}
		data, _ := d["BatteryData"].(map[string]any)
		b := shared.Battery{
			Manufacturer:          cleanName(firstString(d, data, "Manufacturer")),
			Serial:                cleanSerial(firstString(d, data, "Serial", "BatterySerialNumber")),
			DesignCapacityMAh:     firstInt(d, data, "DesignCapacity"),
			FullChargeCapacityMAh: firstInt(d, data, "AppleRawMaxCapacity"),
			CycleCount:            firstInt(d, data, "CycleCount"),
		}
		bats = append(bats, b)
	}
	return bats, true
}

// firstString returns the first non-empty string among keys, looked up in
// the battery dict and then its BatteryData.
func firstString(d, data map[string]any, keys ...string) string {
	for _, m := range []map[string]any{d, data} {
		for _, k := range keys {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

// firstInt returns the first positive integer among keys, as firstString.
func firstInt(d, data map[string]any, keys ...string) int64 {
	for _, m := range []map[string]any{d, data} {
		for _, k := range keys {
			if n, ok := shared.PlistInt(m[k]); ok && n > 0 {
				return int64(n)
			}
		}
	}
	return 0
}
