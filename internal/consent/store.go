package consent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// StoreFileName is the local consent store, next to config.json (#581 item
// 4). Only the service writes it; the session helper hands the owner's click
// to the service over IPC and never touches the file.
const StoreFileName = "consent_store.json"

// StorePath is StoreFileName in the directory of the config file.
func StorePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), StoreFileName)
}

// Decision is the owner's answer (§4).
type Decision string

// Decisions.
const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
)

// Entry is one recorded click.
type Entry struct {
	RequestID string `json:"request_id"`
	// ScriptSHA256 and PayloadSHA256 are the hashes the owner saw and the
	// agent checked against the request's bytes. ScriptSHA256 is "" for a
	// native command (null in the contract).
	ScriptSHA256  string   `json:"script_sha256"`
	PayloadSHA256 string   `json:"payload_sha256"`
	Decision      Decision `json:"decision"`
	// DecidedAt is the local clock at the click. The grace period counts
	// from it, not from any server timestamp.
	DecidedAt time.Time `json:"decided_at"`
	OSUser    string    `json:"os_user"`
	// GraceMinutes is the server's grace_minutes when the owner clicked.
	// Grace never lets it go below MinGrace.
	GraceMinutes int `json:"grace_minutes"`
	// Reported is set once agent_report_consent accepted the decision.
	Reported bool `json:"reported"`
}

// storeVersion is the file format.
const storeVersion = 1

type storeFile struct {
	Version int              `json:"version"`
	Entries map[string]Entry `json:"entries"`
}

// Store is the consent store. Its methods are safe for concurrent use
// within the service, the only process that writes the file.
type Store struct {
	path string
	mu   sync.Mutex
}

// NewStore returns the store at path. The file is created on the first Put.
func NewStore(path string) *Store { return &Store{path: path} }

// load reads the file. A missing file is an empty store. A damaged one is an
// error: callers treat it as "no consent", never as consent.
func (s *Store) load() (map[string]Entry, error) {
	data, err := os.ReadFile(s.path) // #nosec G304 - the agent's own file in its config directory
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]Entry{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read consent store: %w", err)
	}
	var f storeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("consent store is damaged: %w", err)
	}
	if f.Version != storeVersion {
		return nil, fmt.Errorf("consent store has version %d, want %d", f.Version, storeVersion)
	}
	if f.Entries == nil {
		f.Entries = map[string]Entry{}
	}
	return f.Entries, nil
}

func (s *Store) save(entries map[string]Entry) error {
	data, err := json.MarshalIndent(storeFile{Version: storeVersion, Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeSecure(s.path, data); err != nil {
		return fmt.Errorf("write consent store: %w", err)
	}
	return nil
}

// Get returns the entry for requestID.
func (s *Store) Get(requestID string) (Entry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.load()
	if err != nil {
		return Entry{}, false, err
	}
	e, ok := entries[requestID]
	return e, ok, nil
}

// Entries returns every entry.
func (s *Store) Entries() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.load()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	return out, nil
}

// Put records e, replacing any entry for the same request.
func (s *Store) Put(e Entry) error {
	if e.RequestID == "" {
		return errors.New("consent entry without a request id")
	}
	return s.update(func(entries map[string]Entry) bool {
		entries[e.RequestID] = e
		return true
	})
}

// Delete removes the entry for requestID, if any. A consent is used once:
// the executor deletes it when the task runs or is refused.
func (s *Store) Delete(requestID string) error {
	return s.update(func(entries map[string]Entry) bool {
		if _, ok := entries[requestID]; !ok {
			return false
		}
		delete(entries, requestID)
		return true
	})
}

// entryMaxAge is how long an entry is kept. A request expires 72 h after it
// was made (server side), and its task runs within the grace period after
// the click, so an older entry can never be used.
const entryMaxAge = 7 * 24 * time.Hour

// Reconcile drops entries the server no longer lists and whose decision
// wasn't reported yet (§3: cancelled, expired or decided in the portal), and
// every entry older than entryMaxAge. A reported "allow" stays after its
// request leaves the list, because the task it unlocks comes later.
func (s *Store) Reconcile(listed []string, now time.Time) error {
	keep := make(map[string]bool, len(listed))
	for _, id := range listed {
		keep[id] = true
	}
	return s.update(func(entries map[string]Entry) bool {
		changed := false
		for id, e := range entries {
			stale := now.Sub(e.DecidedAt) > entryMaxAge
			gone := !e.Reported && !keep[id]
			if stale || gone {
				delete(entries, id)
				changed = true
			}
		}
		return changed
	})
}

// update applies fn to the entries and saves them if fn reports a change.
func (s *Store) update(fn func(map[string]Entry) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.load()
	if err != nil {
		return err
	}
	if !fn(entries) {
		return nil
	}
	return s.save(entries)
}
