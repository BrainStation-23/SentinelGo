package peripherals

import (
	"errors"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// Every command failing must leave only what the kernel lists in
// /proc/bus/input/devices, not made-up entries (#734).
func TestGet_CommandsFail(t *testing.T) {
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("not available") }
	want := 0
	if content, err := shared.ReadFileContent("/proc/bus/input/devices"); err == nil {
		want = len(parseInputDevices(content))
	}
	if got := getPeripherals(); len(got) != want {
		t.Errorf("got %+v, want only the %d input devices", got, want)
	}
	if got := collectBluetoothDevices(); got != nil {
		t.Errorf("collectBluetoothDevices() = %+v, want nil", got)
	}
}
