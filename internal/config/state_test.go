package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeImport(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const importBody = `{"supabase_url":"https://api.example.com","supabase_key":"anon","device_id":"dev-1","agent_secret":"s3cret-agent"}`

// config.json is imported once, the state holds it from then on, and the
// agent's own changes survive a restart although config.json is still
// there until the agent is healthy.
func TestImportThenState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeImport(t, path, importBody)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentSecret != "s3cret-agent" || cfg.ImportHash == "" {
		t.Fatalf("import: %q %q", cfg.AgentSecret, cfg.ImportHash)
	}
	cfg.SetTokens("access-1", "refresh-1")
	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(StatePath(path))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" && bytes.Contains(blob, []byte("s3cret-agent")) {
		t.Fatal("the state holds the agent secret in plaintext")
	}

	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.GetRefreshToken() != "refresh-1" || again.AgentSecret != "s3cret-agent" {
		t.Fatalf("after restart: %q %q, want the state's", again.GetRefreshToken(), again.AgentSecret)
	}
}

// A changed config.json (install.bat restoring a backup, an older version
// after a rollback) is merged over the state: what it sets wins, the rest
// of the state stays.
func TestChangedImportIsMerged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeImport(t, path, importBody)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetTokens("access-1", "refresh-1")
	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	writeImport(t, path, `{"supabase_url":"https://api.example.com","supabase_key":"anon","device_id":"dev-1","agent_secret":"rotated"}`)
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.AgentSecret != "rotated" || again.GetRefreshToken() != "refresh-1" {
		t.Fatalf("merged: %q %q", again.AgentSecret, again.GetRefreshToken())
	}
}

func TestRetireImports(t *testing.T) {
	never := func(string) bool { return false }
	path := filepath.Join(t.TempDir(), "config.json")
	writeImport(t, path, importBody)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	// Nothing saved yet: the import stays.
	if err := cfg.RetireImports(never); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("deleted before the state held it: %v", err)
	}

	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	// Changed since it was imported: it stays, for the next start.
	writeImport(t, path, importBody+" ")
	if err := cfg.RetireImports(never); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("deleted a changed import: %v", err)
	}

	writeImport(t, path, importBody)
	if err := cfg.RetireImports(never); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the imported config.json is still there: %v", err)
	}
	again, err := Load(path)
	if err != nil || again.AgentSecret != "s3cret-agent" {
		t.Fatalf("after retiring: %q %v", again.AgentSecret, err)
	}
}

func TestMigrates(t *testing.T) {
	for name, want := range map[string]bool{
		"config.json": false, "agent.state": false, "sentinelgo.lock": false, "x.tmp": false,
		"config.json.untrusted-20260101T000000Z": false,
		"update_marker.json":                     false, "update_health.json": false, "update_watchdog.lock": false,
		"update_transition.lock": false, "update_rolledback_marker.json": false, "update_watchdog.log": false,
		"update_rollback.json": true, "tasks.sqlite": true, "enrollment.json": true, "dlp_policy.json": true,
		"upload-proxy-ca.key": true, "emergency-2026-12-08.log": true,
	} {
		if got := MigratesLegacyFile(name); got != want {
			t.Errorf("MigratesLegacyFile(%q) = %v, want %v", name, got, want)
		}
	}
}
