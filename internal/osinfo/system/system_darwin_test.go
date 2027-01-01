package system

import (
	"errors"
	"strings"
	"testing"
)

func stubSystemCommands(t *testing.T, outputs map[string]string) {
	t.Helper()
	orig := runCommand
	runCommand = func(name string, args ...string) (string, error) {
		if out, ok := outputs[strings.Join(append([]string{name}, args...), " ")]; ok {
			return out, nil
		}
		return "", errors.New("command failed: " + name)
	}
	t.Cleanup(func() { runCommand = orig })
}

func TestCollectors_CommandsFail(t *testing.T) {
	stubSystemCommands(t, nil)
	if got := getHardwareModel(); got != "" {
		t.Errorf("model = %q, want empty, not the hostname", got)
	}
	for name, v := range map[string]*string{"fqdn": getFQDN(), "battery": getBatteryCondition(), "chassis": getChassisType()} {
		if v != nil {
			t.Errorf("%s = %q, want nil", name, *v)
		}
	}
	if serial, source := getSerialInfo(); source != SerialSourceHostname {
		t.Errorf("serial %q from %q, want the flagged hostname", serial, source)
	}
	if v := getTPMVersion(); v != "" {
		t.Errorf("tpm = %q, want empty", v)
	}
	if _, _, version := getFirmwareInfo(); version != "" {
		t.Errorf("firmware version = %q, want empty", version)
	}
	if info := getOSInformation(); info.OSVersion != "" || info.OSType != "macOS" {
		t.Errorf("os = %+v, want no version", info)
	}
}

func TestCollectors_Stubbed(t *testing.T) {
	stubSystemCommands(t, map[string]string{
		"system_profiler SPHardwareDataType -json": `{"SPHardwareDataType":[{"machine_name":"MacBook Pro","serial_number":"C02XYZ1234","boot_rom_version":"11881.1"}]}`,
		"system_profiler SPiBridgeDataType -json":  `{"SPiBridgeDataType":[{"ibridge_model_name":"Apple T2 Security Chip"}]}`,
		"sw_vers -productVersion":                  "27.3.1\n",
		"sw_vers -productName":                     "macOS\n",
		"sw_vers -buildVersion":                    "26C91\n",
	})
	if got := getHardwareModel(); got != "MacBook Pro" {
		t.Errorf("model = %q", got)
	}
	if serial, source := getSerialInfo(); serial != "C02XYZ1234" || source != SerialSourceSPHardware {
		t.Errorf("serial = %q from %q", serial, source)
	}
	if v := getTPMVersion(); v != "Apple T2 Security Chip" {
		t.Errorf("tpm = %q", v)
	}
	if _, _, version := getFirmwareInfo(); version != "11881.1" {
		t.Errorf("firmware = %q", version)
	}
	if info := getOSInformation(); info.OSVersion != "27.3.1 (26C91)" || info.OSName != "macOS" {
		t.Errorf("os = %+v", info)
	}
}
