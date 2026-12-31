package ram

import (
	"errors"
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// A failed query must not send made-up memory sticks (#734).
func TestGetRAMs_CommandFails(t *testing.T) {
	orig := runPowerShell
	t.Cleanup(func() { runPowerShell = orig })
	runPowerShell = func(string) (string, error) { return "", errors.New("not available") }
	if got := getRAMs(); !reflect.DeepEqual(got, shared.RAMInfo{}) {
		t.Errorf("getRAMs() = %+v, want nothing", got)
	}
}
