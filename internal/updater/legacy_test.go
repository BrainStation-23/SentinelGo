package updater

import (
	"path/filepath"
	"testing"

	"sentinelgo/internal/config"
)

// The Windows migration (#636) never copies a running update's files out of
// the old data folder: the previous version's watchdog watches them there,
// and a copy would start a second health check for a stale marker. The
// rollback record, naming bad versions, moves.
func TestUpdateFilesStayInTheOldFolder(t *testing.T) {
	for _, name := range []string{markerFileName, healthFileName, watchdogLockName, WatchdogLogName, transitionLockName, rolledBackMarkerName} {
		if config.MigratesLegacyFile(name) {
			t.Errorf("%s would be copied to the new data folder", name)
		}
	}
	if !config.MigratesLegacyFile(rollbackFileName) {
		t.Errorf("%s (the bad versions) wouldn't be copied", rollbackFileName)
	}
}

func TestPendingIn(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Path: filepath.Join(dir, "new", "config.json")}
	if got := healthDir(cfg); got != filepath.Join(dir, "new") {
		t.Fatalf("healthDir %q", got)
	}
	if PendingIn(dir) {
		t.Fatal("pending without a marker")
	}
	if err := writeJSONAtomic(filepath.Join(dir, markerFileName), map[string]string{"to_version": "v9"}); err != nil {
		t.Fatal(err)
	}
	if !PendingIn(dir) {
		t.Fatal("not pending with a marker")
	}
}
