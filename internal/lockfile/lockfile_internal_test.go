package lockfile

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sentinelgo/internal/config"
)

// TestNewLockFile_Path checks the lock lives in one fixed directory per OS,
// not under the account's home directory (#242). NewLockFile ignores MkdirAll
// failures, so this is safe without admin rights.
func TestNewLockFile_Path(t *testing.T) {
	var want string
	switch runtime.GOOS {
	case "windows":
		// The data folder under Program Files (#636), not C:\SentinelGo.
		want = filepath.Join(filepath.Dir(config.WindowsConfigPath), "sentinelgo.lock")
		if !strings.Contains(want, `\SentinelGo\.sentinelgo\`) || strings.HasPrefix(strings.ToLower(want), `c:\sentinelgo\`) {
			t.Fatalf("lock path %q", want)
		}
	case "linux", "darwin":
		want = "/opt/sentinelgo/.sentinelgo/sentinelgo.lock"
	default:
		t.Skipf("no expectation for GOOS=%s", runtime.GOOS)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())

	if got := NewLockFile("sentinelgo").path; filepath.Clean(got) != want {
		t.Errorf("path = %q, want %q", got, want)
	}
}
