package system

import (
	"errors"
	"testing"
)

// The model never falls back to the hostname or the chassis number (#732).
func TestGetHardwareModel_Linux(t *testing.T) {
	stubHostRoot(t)
	writeHostFile(t, "/sys/class/dmi/id/chassis_type", []byte("3\n"))
	if got := getHardwareModel(); got != "" {
		t.Errorf("no DMI model: got %q, want empty", got)
	}
	writeHostFile(t, "/proc/device-tree/model", []byte("Raspberry Pi 4 Model B Rev 1.5\x00"))
	if got := getHardwareModel(); got != "Raspberry Pi 4 Model B Rev 1.5" {
		t.Errorf("device tree: got %q", got)
	}
	writeHostFile(t, "/sys/class/dmi/id/board_name", []byte("20XW\n"))
	writeHostFile(t, "/sys/class/dmi/id/product_name", []byte("  \n"))
	if got := getHardwareModel(); got != "20XW" {
		t.Errorf("blank product name: got %q, want the board name", got)
	}
	writeHostFile(t, "/sys/class/dmi/id/product_name", []byte("ThinkPad X1\n"))
	if got := getHardwareModel(); got != "ThinkPad X1" {
		t.Errorf("DMI: got %q", got)
	}
}

func TestCollectors_CommandsFail(t *testing.T) {
	stubHostRoot(t)
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("command failed") }

	if v := getFQDN(); v != nil {
		t.Errorf("fqdn = %q, want nil", *v)
	}
	if serial, source := getSerialInfo(); source != SerialSourceHostname {
		t.Errorf("serial %q from %q, want the flagged hostname", serial, source)
	}
	if got := GetOSQueryVersion(); got != "not installed" {
		t.Errorf("osquery = %q", got)
	}
	if v := getTPMVersion(); v != "" {
		t.Errorf("tpm = %q, want empty", v)
	}
	if b := getBoard(); b != nil {
		t.Errorf("board = %+v, want nil", b)
	}
	if info := getOSInformation(); info.OSVersion != "" || info.OSType != "Linux" {
		t.Errorf("os = %+v, want no version", info)
	}
}
