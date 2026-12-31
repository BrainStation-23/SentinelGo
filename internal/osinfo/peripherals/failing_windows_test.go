package peripherals

import (
	"errors"
	"testing"
)

// Every command failing must send no list at all, not made-up entries (#734).
func TestGet_CommandsFail(t *testing.T) {
	orig := runPowerShell
	t.Cleanup(func() { runPowerShell = orig })
	runPowerShell = func(string) (string, error) { return "", errors.New("not available") }
	if got := getPeripherals(); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}
