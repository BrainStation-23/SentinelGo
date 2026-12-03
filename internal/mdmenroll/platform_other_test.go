//go:build !darwin && !windows

package mdmenroll

import "testing"

// The console isn't read here: no session, and its lock state is unknown.
func TestPlatformOther(t *testing.T) {
	if _, ok := ConsoleSession(); ok {
		t.Error("ConsoleSession found a session")
	}
	if _, known := ConsoleLocked("1000"); known {
		t.Error("ConsoleLocked knew the lock state")
	}
}
