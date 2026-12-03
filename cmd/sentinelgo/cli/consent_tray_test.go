package cli

import (
	"log"
	"os"
	"runtime"
	"testing"
)

// `sentinelgo consent-tray` ends when the helper closes its stdin: cleanly
// on Windows, where the badge needs only a hidden window, and with 1 where
// there's no tray to show it on (a Linux machine without a session bus).
// macOS runs AppKit's loop, which only a real menu bar ends.
func TestRunConsentTray(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("AppKit's run loop doesn't return in a test")
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/sentinelgo-test-bus")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close() // the helper is gone
	oldIn, oldPrefix := os.Stdin, log.Prefix()
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldIn; log.SetPrefix(oldPrefix); _ = r.Close() })

	want := 1
	if runtime.GOOS == "windows" {
		want = 0
	}
	if got := RunConsentTray(); got != want {
		t.Errorf("RunConsentTray = %d, want %d", got, want)
	}
}
