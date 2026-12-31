package ram

import (
	"errors"
	"testing"
)

// With dmidecode and lshw failing, only the kernel's total is known: details
// that weren't read stay empty (#734).
func TestGetRAMs_CommandsFail(t *testing.T) {
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("not available") }
	got := getRAMs()
	if got.TotalCapacity == 0 {
		t.Error("the total from /proc/meminfo is missing")
	}
	for _, r := range got.RAMs {
		if r.Serial != "" || r.ClockSpeedMHz != 0 {
			t.Errorf("details nobody read: %+v", r)
		}
	}
}
