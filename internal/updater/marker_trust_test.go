package updater

import (
	"os"
	"path/filepath"
	"testing"

	"sentinelgo/internal/config"
)

// A marker the agent didn't write, naming a program or files of its own
// choosing, is never acted on: the agent would start its watchdog_path as
// SYSTEM or root and write and delete its health_path (#623 review: a
// standard user could plant one in a C:\SentinelGo they created).
func TestStartHealthCheck_IgnoresMarkerWithForeignPaths(t *testing.T) {
	resetHealthState(t)
	spawned := stubSpawn(t)
	prev := config.Version
	config.Version = "v2.0.0"
	t.Cleanup(func() { config.Version = prev })

	dir := t.TempDir()
	elsewhere := t.TempDir()
	cfg := &config.Config{Path: filepath.Join(dir, "config.json")}
	valid := withPaths(Marker{FromVersion: "v1.0.0", ToVersion: "v2.0.0"}, dir)
	for name, edit := range map[string]func(*Marker){
		"watchdog_path": func(m *Marker) { m.WatchdogPath = filepath.Join(elsewhere, "payload.exe") },
		"health_path":   func(m *Marker) { m.HealthPath = filepath.Join(elsewhere, healthFileName) },
		"record_path":   func(m *Marker) { m.RecordPath = filepath.Join(elsewhere, rollbackFileName) },
	} {
		t.Run(name, func(t *testing.T) {
			m := valid
			edit(&m)
			markerPath := filepath.Join(dir, markerFileName)
			if err := writeJSONAtomic(markerPath, m); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadMarker(markerPath); err == nil {
				t.Fatal("ReadMarker accepted it")
			}
			StartHealthCheck(t.Context(), cfg)
			if len(*spawned) != 0 {
				t.Fatalf("started a watchdog: %v", *spawned)
			}
			if _, err := os.Stat(filepath.Join(elsewhere, healthFileName)); !os.IsNotExist(err) {
				t.Fatalf("wrote a health file outside the folder: %v", err)
			}
		})
	}

	if err := writeJSONAtomic(filepath.Join(dir, markerFileName), valid); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMarker(filepath.Join(dir, markerFileName)); err != nil {
		t.Fatalf("a marker as beginHealthWatch writes it: %v", err)
	}
}
