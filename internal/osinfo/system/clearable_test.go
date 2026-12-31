package system

import (
	"errors"
	"io/fs"
	"testing"
)

var errRead = errors.New("timed out")

// assertClearable compares a clearable value; want nil means "couldn't read".
func assertClearable(t *testing.T, name string, got, want *string) {
	t.Helper()
	show := func(p *string) string {
		if p == nil {
			return "unread"
		}
		return `"` + *p + `"`
	}
	if show(got) != show(want) {
		t.Errorf("%s = %s, want %s", name, show(got), show(want))
	}
}

func ptr(s string) *string { return &s }

func TestFQDNValue(t *testing.T) {
	assertClearable(t, "failed lookup", fqdnValue("", errRead), nil)
	assertClearable(t, "empty answer", fqdnValue("\n", nil), nil)
	assertClearable(t, "no domain", fqdnValue("pc-1\n", nil), ptr(""))
	assertClearable(t, "domain", fqdnValue("pc-1.corp.example\r\n", nil), ptr("pc-1.corp.example"))
	assertClearable(t, "rooted", fqdnValue("pc-1.corp.example.", nil), ptr("pc-1.corp.example"))
}

func fakeFiles(files map[string]string, failing ...string) func(string) (string, error) {
	return func(path string) (string, error) {
		for _, f := range failing {
			if f == path {
				return "", errRead
			}
		}
		if c, ok := files[path]; ok {
			return c, nil
		}
		return "", &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
}

func TestLinuxBatteryCondition(t *testing.T) {
	const bat0, bat1 = "/sys/class/power_supply/BAT0/", "/sys/class/power_supply/BAT1/"
	assertClearable(t, "no battery", linuxBatteryCondition(fakeFiles(nil)), ptr(""))
	assertClearable(t, "read error", linuxBatteryCondition(fakeFiles(nil, bat0+"status")), nil)
	assertClearable(t, "empty status", linuxBatteryCondition(fakeFiles(map[string]string{bat0 + "status": "\n"})), nil)
	assertClearable(t, "charging", linuxBatteryCondition(fakeFiles(map[string]string{
		bat0 + "status": "Charging\n", bat0 + "capacity": "83\n",
	})), ptr("Charging (83%)"))
	assertClearable(t, "second battery, no capacity", linuxBatteryCondition(fakeFiles(map[string]string{
		bat1 + "status": "Full\n",
	}, bat0+"status")), ptr("Full"))
}

func TestWindowsBatteryCondition(t *testing.T) {
	assertClearable(t, "failed query", windowsBatteryCondition("", errRead), nil)
	assertClearable(t, "no battery", windowsBatteryCondition("\r\n", nil), ptr(""))
	assertClearable(t, "one", windowsBatteryCondition("2\r\n", nil), ptr("AC Power"))
	assertClearable(t, "two", windowsBatteryCondition("1\r\n2\r\n", nil), ptr("Discharging"))
	assertClearable(t, "unlisted code", windowsBatteryCondition("11", nil), ptr("Unknown"))
}

func TestPmsetBatteryCondition(t *testing.T) {
	const line = " -InternalBattery-0 (id=1234567)\t80%; discharging; 5:12 remaining present: true\n"
	assertClearable(t, "failed", pmsetBatteryCondition("", errRead), nil)
	assertClearable(t, "unexpected output", pmsetBatteryCondition("usage: pmset", nil), nil)
	assertClearable(t, "desktop Mac", pmsetBatteryCondition("Now drawing from 'AC Power'\n", nil), ptr(""))
	assertClearable(t, "on AC", pmsetBatteryCondition("Now drawing from 'AC Power'\n"+line, nil), ptr("Charging"))
	assertClearable(t, "on battery", pmsetBatteryCondition("Now drawing from 'Battery Power'\n"+line, nil), ptr("Discharging (80%)"))
}

func TestWindowsChassisType(t *testing.T) {
	assertClearable(t, "failed", windowsChassisType("", errRead), nil)
	assertClearable(t, "none reported", windowsChassisType("\r\n", nil), ptr(""))
	assertClearable(t, "not a number", windowsChassisType("error", nil), nil)
	assertClearable(t, "laptop", windowsChassisType("10\r\n", nil), ptr("Notebook"))
	assertClearable(t, "braces", windowsChassisType("{3}", nil), ptr("Desktop"))
	assertClearable(t, "unlisted", windowsChassisType("1", nil), ptr("Other"))
}

func TestLinuxChassisType(t *testing.T) {
	const code, product = "/sys/class/dmi/id/chassis_type", "/sys/class/dmi/id/product_name"
	assertClearable(t, "no DMI", linuxChassisType(fakeFiles(nil)), ptr("Other"))
	assertClearable(t, "unreadable", linuxChassisType(fakeFiles(nil, code)), nil)
	assertClearable(t, "laptop", linuxChassisType(fakeFiles(map[string]string{code: "10\n"})), ptr("Notebook"))
	assertClearable(t, "VM", linuxChassisType(fakeFiles(map[string]string{code: "1\n", product: "KVM"})), ptr("VM"))
}

func TestDarwinChassisType(t *testing.T) {
	assertClearable(t, "model unread", darwinChassisType(""), nil)
	assertClearable(t, "laptop", darwinChassisType("MacBook Pro"), ptr("Notebook"))
}
