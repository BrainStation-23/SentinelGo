package battery

import (
	"errors"
	"testing"
)

func TestGetBatteries_CommandFails(t *testing.T) {
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("command failed") }
	if bats := getBatteries(); bats != nil {
		t.Errorf("got %+v, want nil (field omitted)", bats)
	}
}
