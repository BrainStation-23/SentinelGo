package power

import (
	"errors"
	"reflect"
	"testing"
)

// A failed ioreg gives no reading, not zero watts (#734).
func TestReadPower_CommandFails(t *testing.T) {
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	runCommand = func(string, ...string) (string, error) { return "", errors.New("not available") }
	if got := ReadPower(); !reflect.DeepEqual(got, Reading{}) {
		t.Errorf("ReadPower() = %+v, want nothing read", got)
	}
}
