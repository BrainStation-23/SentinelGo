package config

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// newSaveableConfig builds a minimal config that passes validateConfig so
// SaveAtomic can run, writing to a temp path.
func newSaveableConfig(t *testing.T) *Config {
	t.Helper()
	return &Config{
		Path:             filepath.Join(t.TempDir(), "config.json"),
		SupabaseURL:      "https://example.supabase.co",
		SupabaseKey:      "anon-key",
		DeviceID:         "dev-1",
		UpdateInterval:   Duration(5 * time.Minute),
		LogFlushInterval: Duration(5 * time.Minute),
		AccessToken:      "initial",
		RefreshToken:     "initial",
	}
}

// TestSaveAtomic_ConcurrentSavesAndTokenWrites exercises concurrent SaveAtomic
// and SetTokens calls. Under -race this fails if the token writes or the temp
// file handling are not properly synchronised (the old fixed ".tmp" path and
// unguarded field writes raced).
func TestSaveAtomic_ConcurrentSavesAndTokenWrites(t *testing.T) {
	cfg := newSaveableConfig(t)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			cfg.SetTokens("access", "refresh")
		}(i)
		go func() {
			defer wg.Done()
			if err := cfg.SaveAtomic(); err != nil {
				t.Errorf("SaveAtomic: %v", err)
			}
		}()
	}
	wg.Wait()

	// File must be loadable and intact (not torn) after the concurrent churn.
	loaded, err := Load(cfg.Path)
	if err != nil {
		t.Fatalf("Load after concurrent saves: %v", err)
	}
	if loaded.SupabaseURL != "https://example.supabase.co" {
		t.Errorf("config corrupted: SupabaseURL = %q", loaded.SupabaseURL)
	}
}

// Sealing and writing run outside tokenMu: a slow seal (systemd-creds or
// security under load) doesn't hold up the token reads every RPC makes
// (#623 review). The save waits its turn, and an older snapshot never
// replaces a newer one on disk.
func TestSaveAtomic_SlowWriteDoesNotBlockTokenReads(t *testing.T) {
	cfg := newSaveableConfig(t)
	cfg.saveMu.Lock() // a save in progress
	done := make(chan error, 1)
	go func() { done <- cfg.SaveAtomic() }()

	read := make(chan string, 1)
	go func() {
		time.Sleep(50 * time.Millisecond) // let the save take its snapshot
		read <- cfg.GetAccessToken()
	}()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("reading the token waited for the save")
	}

	cfg.SetTokens("newer", "newer")
	if err := func() error { cfg.saveMu.Unlock(); return <-done }(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	// An older snapshot, taken before the newer save, is skipped.
	cfg.saveMu.Lock()
	cfg.savedSeq += 10
	cfg.saveMu.Unlock()
	cfg.SetTokens("stale", "stale")
	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	got, err := Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetAccessToken() != "newer" {
		t.Fatalf("saved %q, want the newer snapshot", got.GetAccessToken())
	}
}
