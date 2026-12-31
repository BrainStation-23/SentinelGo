package battery

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// windowsBatteryJSON is windowsBatteryQuery's output on a ThinkPad: one
// battery, Chemistry "LiP " (0x2050694C).
const windowsBatteryJSON = `{"Static":[{"InstanceName":"ACPI\\PNP0C0A\\0_0","ManufactureName":"SMP","SerialNumber":"1290","Chemistry":542140748,"Capabilities":2147483648,"DesignedCapacity":57000}],` +
	`"Full":[{"InstanceName":"ACPI\\PNP0C0A\\0_0","FullChargedCapacity":49870}],` +
	`"Cycles":[{"InstanceName":"ACPI\\PNP0C0A\\0_0","CycleCount":312}],` +
	`"Win32":[{"Chemistry":2,"DesignCapacity":null,"FullChargeCapacity":null}]}`

func TestParseWindowsBatteries(t *testing.T) {
	const (
		static = `"Static":[{"InstanceName":"a","ManufactureName":"SMP","SerialNumber":"1290","Chemistry":542140748,"Capabilities":2147483648,"DesignedCapacity":57000}]`
		full   = `"Full":[{"InstanceName":"a","FullChargedCapacity":49870}]`
		cycles = `"Cycles":[{"InstanceName":"a","CycleCount":312}]`
		win32  = `"Win32":[{"Chemistry":6,"DesignCapacity":57010,"FullChargeCapacity":49000}]`
	)
	all := shared.Battery{Manufacturer: "SMP", Serial: "1290", Chemistry: "LiP",
		DesignCapacityMWh: 57000, FullChargeCapacityMWh: 49870, CycleCount: 312}
	without := func(change func(b *shared.Battery)) []shared.Battery {
		b := all
		change(&b)
		return []shared.Battery{b}
	}
	cases := []struct {
		name, in string
		want     []shared.Battery
		wantOK   bool
	}{
		{"every class", windowsBatteryJSON, []shared.Battery{all}, true},
		{"static denied, Win32_Battery fills in (#727)", `{"Static":null,` + full + `,` + cycles + `,` + win32 + `}`,
			[]shared.Battery{{Chemistry: "LION", DesignCapacityMWh: 57010, FullChargeCapacityMWh: 49870, CycleCount: 312}}, true},
		{"static and Win32_Battery denied", `{"Static":null,` + full + `,` + cycles + `,"Win32":null}`,
			[]shared.Battery{{FullChargeCapacityMWh: 49870, CycleCount: 312}}, true},
		{"static denied, relative capacity isn't mWh", `{"Static":null,"Full":[{"InstanceName":"a","FullChargedCapacity":97}],"Cycles":null,"Win32":null}`,
			[]shared.Battery{{}}, true},
		{"full denied", `{` + static + `,"Full":null,` + cycles + `,` + win32 + `}`,
			without(func(b *shared.Battery) { b.FullChargeCapacityMWh = 0 }), true},
		{"cycles denied", `{` + static + `,` + full + `,"Cycles":null,` + win32 + `}`,
			without(func(b *shared.Battery) { b.CycleCount = 0 }), true},
		{"only Win32_Battery", `{"Static":null,"Full":null,"Cycles":null,` + win32 + `}`,
			[]shared.Battery{{Chemistry: "LION", DesignCapacityMWh: 57010, FullChargeCapacityMWh: 49000}}, true},
		{"relative capacities, unknown cycles, placeholder serial",
			`{"Static":[{"InstanceName":"a","ManufactureName":"","SerialNumber":"0000","Chemistry":1313818956,"Capabilities":1073741824,"DesignedCapacity":100}],` +
				`"Full":[{"InstanceName":"a","FullChargedCapacity":97}],"Cycles":[{"InstanceName":"a","CycleCount":4294967295}],"Win32":[]}`,
			[]shared.Battery{{Chemistry: "LION"}}, true},
		{"two batteries, Win32_Battery can't be matched",
			`{"Static":null,"Full":[{"InstanceName":"a","FullChargedCapacity":20000},{"InstanceName":"b","FullChargedCapacity":30000}],"Cycles":[{"InstanceName":"b","CycleCount":9}],` +
				`"Win32":[{"DesignCapacity":25000},{"DesignCapacity":35000}]}`,
			[]shared.Battery{{FullChargeCapacityMWh: 20000}, {FullChargeCapacityMWh: 30000, CycleCount: 9}}, true},
		{"desktop", `{"Static":[],"Full":[],"Cycles":[],"Win32":[]}`, []shared.Battery{}, true},
		{"desktop, static denied", `{"Static":null,"Full":[],"Cycles":[],"Win32":[]}`, []shared.Battery{}, true},
		{"everything denied", `{"Static":null,"Full":null,"Cycles":null,"Win32":null}`, nil, false},
		{"no output", "", nil, false},
		{"junk", "Get-CimInstance : error", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseWindowsBatteries(c.in)
			if ok != c.wantOK || !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %+v (ok %v)\nwant %+v (ok %v)", got, ok, c.want, c.wantOK)
			}
		})
	}
}

func TestWindowsChemistry(t *testing.T) {
	cases := map[int64]string{
		0x4E4F494C: "LION", 0x6341_6250: "PbAc", 0x484D_694E: "NiMH",
		0: "", -1: "", 0x01020304: "", 1 << 40: "",
	}
	for in, want := range cases {
		if got := windowsChemistry(in); got != want {
			t.Errorf("windowsChemistry(%#x) = %q, want %q", in, got, want)
		}
	}
}

func writeSupply(t *testing.T, root, name string, attrs map[string]string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range attrs {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadLinuxBatteries(t *testing.T) {
	root := t.TempDir()
	writeSupply(t, root, "AC", map[string]string{"type": "Mains", "online": "1"})
	writeSupply(t, root, "BAT0", map[string]string{
		"type": "Battery", "manufacturer": "SMP", "serial_number": " 1290 ", "technology": "Li-poly",
		"energy_full_design": "57000000", "energy_full": "49870000", "cycle_count": "312",
	})
	// charge_* only, with a design voltage.
	writeSupply(t, root, "BAT1", map[string]string{
		"type": "Battery", "manufacturer": "LGC", "serial_number": "Default string", "technology": "Li-ion",
		"charge_full_design": "4000000", "charge_full": "3500000", "voltage_min_design": "11400000", "cycle_count": "0",
	})
	// A wireless mouse's battery isn't the machine's.
	writeSupply(t, root, "hidpp_battery_0", map[string]string{"type": "Battery", "scope": "Device", "serial_number": "4084-1234"})

	got, ok := readLinuxBatteries(root)
	want := []shared.Battery{
		{Manufacturer: "SMP", Serial: "1290", Chemistry: "Li-poly", DesignCapacityMWh: 57000, FullChargeCapacityMWh: 49870, CycleCount: 312},
		{Manufacturer: "LGC", Chemistry: "Li-ion", DesignCapacityMWh: 45600, FullChargeCapacityMWh: 39900, DesignCapacityMAh: 4000, FullChargeCapacityMAh: 3500},
	}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v (ok %v)\nwant %+v", got, ok, want)
	}

	// A desktop: power supplies but no battery, or no power_supply at all.
	desk := t.TempDir()
	writeSupply(t, desk, "AC", map[string]string{"type": "Mains"})
	for _, r := range []string{desk, filepath.Join(desk, "missing")} {
		got, ok = readLinuxBatteries(r)
		if !ok || got == nil || len(got) != 0 {
			t.Errorf("readLinuxBatteries(%s) = %+v (ok %v), want []", r, got, ok)
		}
	}

	// A supply whose type can't be read fails the collection: reporting
	// no battery would be wrong if it is one.
	broken := t.TempDir()
	writeSupply(t, broken, "BAT0", map[string]string{"manufacturer": "SMP"})
	if got, ok := readLinuxBatteries(broken); ok || got != nil {
		t.Errorf("unreadable type: %+v (ok %v), want a failure", got, ok)
	}
}

// ioregBattery is trimmed `ioreg -rn AppleSmartBattery -a` output from an
// Apple silicon MacBook: MaxCapacity is a percentage.
const ioregBattery = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
	<dict>
		<key>AppleRawMaxCapacity</key><integer>4380</integer>
		<key>BatteryData</key>
		<dict>
			<key>CycleCount</key><integer>99</integer>
			<key>DesignCapacity</key><integer>4382</integer>
			<key>Serial</key><string>F8Y2131A0R2Q05GAX</string>
		</dict>
		<key>CycleCount</key><integer>99</integer>
		<key>DesignCapacity</key><integer>4382</integer>
		<key>DeviceName</key><string>bq40z651</string>
		<key>Manufacturer</key><string>SMP</string>
		<key>MaxCapacity</key><integer>100</integer>
	</dict>
</array>
</plist>`

func TestParseMacBatteries(t *testing.T) {
	got, ok := parseMacBatteries(ioregBattery)
	want := []shared.Battery{{
		Manufacturer: "SMP", Serial: "F8Y2131A0R2Q05GAX",
		DesignCapacityMAh: 4382, FullChargeCapacityMAh: 4380, CycleCount: 99,
	}}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v (ok %v), want %+v", got, ok, want)
	}
	for _, in := range []string{"", `<plist version="1.0"><array/></plist>`} {
		got, ok = parseMacBatteries(in)
		if !ok || got == nil || len(got) != 0 {
			t.Errorf("desktop Mac %q: got %+v (ok %v), want []", in, got, ok)
		}
	}
	if got, ok = parseMacBatteries("ioreg: error"); ok || got != nil {
		t.Errorf("junk: got %+v (ok %v), want nil, false", got, ok)
	}
}
