//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// useDirs points the default and old Windows data folders at temp folders.
func useDirs(t *testing.T) (newDir, legacy string) {
	t.Helper()
	root := t.TempDir()
	newDir = filepath.Join(root, "Program Files", "SentinelGo", ".sentinelgo")
	legacy = filepath.Join(root, "SentinelGo", ".sentinelgo")
	savedPath, savedLegacy := WindowsConfigPath, LegacyWindowsDir
	WindowsConfigPath, LegacyWindowsDir = filepath.Join(newDir, "config.json"), legacy
	t.Cleanup(func() { WindowsConfigPath, LegacyWindowsDir = savedPath, savedLegacy })
	return newDir, legacy
}

// An agent whose service still passes the old -config path uses the new
// folder: it imports the old config.json, copies the other files an
// administrator or the agent wrote (not a user's, not a running update's),
// and removes the old folder once healthy and no update is pending.
func TestLegacyFolderMigration(t *testing.T) {
	newDir, legacy := useDirs(t)
	writeImport(t, filepath.Join(legacy, "config.json"), importBody)
	for _, f := range []string{"tasks.sqlite", "update_rollback.json", "update_marker.json", "sentinelgo.lock", filepath.Join("dlp-quarantine", "q1")} {
		writeImport(t, filepath.Join(legacy, f), "data "+f)
	}
	planted := filepath.Join(legacy, "dlp_policy.json")
	writeImport(t, planted, "planted")
	letEveryoneWrite(t, planted)

	cfg, err := Load(filepath.Join(legacy, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(cfg.Path, filepath.Join(newDir, "config.json")) {
		t.Fatalf("path %q, want the new folder", cfg.Path)
	}
	if cfg.AgentSecret != "s3cret-agent" || cfg.LegacyDir() != legacy {
		t.Fatalf("imported %q, legacy %q", cfg.AgentSecret, cfg.LegacyDir())
	}
	for f, want := range map[string]bool{
		"tasks.sqlite": true, "update_rollback.json": true, filepath.Join("dlp-quarantine", "q1"): true,
		"update_marker.json": false, "sentinelgo.lock": false, "dlp_policy.json": false, "config.json": false,
	} {
		_, err := os.Stat(filepath.Join(newDir, f))
		if got := err == nil; got != want {
			t.Errorf("%s copied: %v, want %v", f, got, want)
		}
	}
	if b, err := ReadSecretFile(filepath.Join(newDir, "tasks.sqlite"), 1<<10); err != nil || string(b) != "data tasks.sqlite" {
		t.Errorf("the copy: %q %v", b, err)
	}

	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	// A self-update waits for its confirmation there: the folder stays.
	if err := cfg.RetireImports(func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); err != nil || cfg.LegacyDir() == "" {
		t.Fatalf("removed while an update was pending: %v", err)
	}
	if err := cfg.RetireImports(func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(legacy)); !os.IsNotExist(err) || cfg.LegacyDir() != "" {
		t.Fatalf("the old folder is still there: %v %q", err, cfg.LegacyDir())
	}

	again, err := Load(WindowsConfigPath)
	if err != nil || again.AgentSecret != "s3cret-agent" || again.LegacyDir() != "" {
		t.Fatalf("after migrating: %q %q %v", again.AgentSecret, again.LegacyDir(), err)
	}
}
