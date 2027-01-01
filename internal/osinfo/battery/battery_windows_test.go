package battery

import (
	"errors"
	"testing"
)

func TestGetBatteries_CommandFails(t *testing.T) {
	orig := runPowerShell
	t.Cleanup(func() { runPowerShell = orig })
	runPowerShell = func(string) (string, error) { return "", errors.New("command failed") }
	if bats := getBatteries(); bats != nil {
		t.Errorf("got %+v, want nil (field omitted)", bats)
	}
}
