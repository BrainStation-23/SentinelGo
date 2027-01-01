package printers

import (
	"errors"
	"testing"
)

// Every command failing must send no list at all, not made-up entries (#734).
func TestGet_CommandsFail(t *testing.T) {
	origPS, orig := runPowerShell, runCommand
	t.Cleanup(func() { runPowerShell, runCommand = origPS, orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("not available") }
	runPowerShell = func(string) (string, error) { return "", errors.New("not available") }
	if got := getPrinters(); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}
