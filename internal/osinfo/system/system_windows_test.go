package system

import (
	"errors"
	"testing"
)

func TestCollectors_CommandsFail(t *testing.T) {
	orig := runPowerShell
	t.Cleanup(func() { runPowerShell = orig })
	runPowerShell = func(string) (string, error) { return "", errors.New("command failed") }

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
	if v := getAssetTag(); v != "" {
		t.Errorf("asset tag = %q, want empty", v)
	}
	if b := getBoard(); b != nil {
		t.Errorf("board = %+v, want nil", b)
	}
	if info := getOSInformation(); info.OSVersion != "" {
		t.Errorf("os = %+v, want no version", info)
	}
}
