package store

import (
	"path/filepath"
	"testing"
	"time"

	"sentinelgo/internal/taskstore"
)

// The consent fields (#581) survive the local store, so a task held for its
// grace period keeps them across a restart, and payload_json keeps its exact
// bytes.
func TestTaskConsentFields_RoundTrip(t *testing.T) {
	ts := newTaskStoreForTest(t)
	payload := `{"profile": "all"}` // not what json.Marshal would produce
	nb := time.Date(2026, 12, 1, 14, 32, 10, 0, time.UTC)
	tasks := []taskstore.Task{
		{ID: "req", Slug: "clear-teams-cache", RequestID: "r1", Provenance: "request", NotBefore: &nb,
			ScriptSHA256: "aa", PayloadJSON: &payload, PayloadSHA256: "bb"},
		{ID: "hk", Slug: "sync-inventory", Provenance: "housekeeping"},
	}
	if err := ts.StoreTasks(tasks); err != nil {
		t.Fatalf("StoreTasks: %v", err)
	}
	got, err := ts.GetAssignedTasks()
	if err != nil || len(got) != 2 {
		t.Fatalf("GetAssignedTasks = %+v, %v", got, err)
	}
	byID := map[string]taskstore.Task{got[0].ID: got[0], got[1].ID: got[1]}
	r := byID["req"]
	if r.RequestID != "r1" || r.Provenance != "request" || r.ScriptSHA256 != "aa" || r.PayloadSHA256 != "bb" {
		t.Errorf("request task = %+v", r)
	}
	if r.PayloadJSON == nil || *r.PayloadJSON != payload {
		t.Errorf("payload_json = %v, want %q exactly", r.PayloadJSON, payload)
	}
	if r.NotBefore == nil || !r.NotBefore.Equal(nb) {
		t.Errorf("not_before = %v, want %v", r.NotBefore, nb)
	}
	h := byID["hk"]
	if h.Provenance != "housekeeping" || h.RequestID != "" || h.PayloadJSON != nil || h.NotBefore != nil {
		t.Errorf("housekeeping task = %+v, want null consent fields", h)
	}
}

// A row stored before migration 7 loads with no provenance, so the executor
// refuses it rather than running it unchecked.
func TestTaskConsentFields_MigrationV7KeepsOldRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := Migrate(db, tasksMigrations[:6]); err != nil {
		t.Fatalf("Migrate to v6: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO tasks (id, command_id, slug, name, description, category, tags, payload, scripts, status, note, created_by)
		VALUES ('old', 'c', 's', 'n', '', '', '[]', '{}', '{}', 'assigned', '', '')`); err != nil {
		t.Fatalf("insert v6 row: %v", err)
	}
	_ = db.Close()

	ts, err := NewTaskStore(path)
	if err != nil {
		t.Fatalf("NewTaskStore (migrate from v6): %v", err)
	}
	t.Cleanup(func() { _ = ts.Close() })
	got, err := ts.GetAssignedTasks()
	if err != nil || len(got) != 1 || got[0].Provenance != "" || got[0].PayloadJSON != nil {
		t.Fatalf("GetAssignedTasks = %+v, %v; want the old task with no provenance", got, err)
	}
}
