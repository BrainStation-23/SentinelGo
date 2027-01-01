package printers

import (
	"errors"
	"os"
	"testing"
)

// lpstat failing must send no list at all, not made-up entries (#734).
func TestGet_CommandsFail(t *testing.T) {
	if _, err := os.ReadFile("/etc/cups/printers.conf"); err == nil {
		t.Skip("this machine has a CUPS configuration")
	}
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("not available") }
	if got := getPrinters(); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}
