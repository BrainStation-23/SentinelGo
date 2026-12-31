package system

import "testing"

func TestMacSystemParsers(t *testing.T) {
	if s, ok := serialFromIoregLine(`    |   "IOPlatformSerialNumber" = "C02XYZ1234"`); !ok || s != "C02XYZ1234" {
		t.Errorf("ioreg serial = %q, %v", s, ok)
	}
	if _, ok := serialFromIoregLine(`    |   "IOPlatformUUID" = "x"`); ok {
		t.Error("another key was read as the serial")
	}
	for _, in := range []map[string]any{nil, {"SPHardwareDataType": "x"}, {"SPHardwareDataType": []any{}}, {"SPHardwareDataType": []any{"x"}}} {
		if _, ok := firstDarwinHardwareItem(in); ok {
			t.Errorf("firstDarwinHardwareItem(%v) = ok", in)
		}
	}
	if _, ok := firstDarwinHardwareItem(map[string]any{"SPHardwareDataType": []any{map[string]any{}}}); !ok {
		t.Error("a hardware item wasn't found")
	}
	if s, ok := batteryStatusFromProfilerOutput("{\n  \"BatteryStatus\" : \"Good\",\n}"); !ok || s != "Good" {
		t.Errorf("battery status = %q, %v", s, ok)
	}
	if _, ok := batteryStatusFromProfilerOutput("{}"); ok {
		t.Error("no status was read as one")
	}
}
