package consent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/supabase"
)

// serverFake answers both consent RPCs: the §3 fixture, and §4 with
// reportErr (nil: approved).
type serverFake struct {
	mu        sync.Mutex
	requests  string
	reportErr error
	reports   []map[string]any
	fetches   int
}

func (s *serverFake) RPC(_ context.Context, fn string, params, out any, _ ...supabase.CallOption) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch fn {
	case GetRequestsRPC:
		s.fetches++
		return json.Unmarshal([]byte(s.requests), out)
	case ReportRPC:
		s.reports = append(s.reports, params.(map[string]any))
		if s.reportErr != nil {
			return s.reportErr
		}
		return json.Unmarshal([]byte(`{"status":"approved","not_before":"2026-12-01T14:32:10Z"}`), out)
	}
	return errors.New("unexpected RPC " + fn)
}

func (s *serverFake) reported() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.reports...)
}

// askerFake is the console session and its helper.
type askerFake struct {
	mu      sync.Mutex
	session string
	user    string
	choice  string
	asks    []Prompt
}

func (a *askerFake) ConsoleUser() (string, string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.session, a.user, a.session != ""
}

func (a *askerFake) Ask(_ context.Context, _ string, p Prompt) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asks = append(a.asks, p)
	return a.choice, nil
}

func (a *askerFake) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.asks)
}

type runnerFixture struct {
	r      *Runner
	server *serverFake
	asker  *askerFake
	now    time.Time
}

func newRunnerFixture(t *testing.T, choice string) *runnerFixture {
	t.Helper()
	f := &runnerFixture{
		server: &serverFake{requests: string(readFixture(t, "get-consent-requests.json"))},
		asker:  &askerFake{session: "1", user: `CORP\karim`, choice: choice},
		now:    time.Date(2026, 12, 1, 14, 2, 0, 0, time.UTC),
	}
	f.r = &Runner{
		RPC: f.server, Store: NewStore(filepath.Join(t.TempDir(), StoreFileName)), Asker: f.asker,
		GOOS: "windows", Now: func() time.Time { return f.now },
	}
	return f
}

func (f *runnerFixture) poll(t *testing.T) {
	t.Helper()
	if err := f.r.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.r.Wait()
}

const fixtureRequest = "8f0c2b6e-1d7a-4c39-9a51-2f4e8b7d6c01"

func TestRunner_AllowRecordsAndReports(t *testing.T) {
	f := newRunnerFixture(t, "allow")
	f.poll(t)

	if f.asker.count() != 1 {
		t.Fatalf("asked %d times, want 1", f.asker.count())
	}
	p := f.asker.asks[0]
	for _, want := range []string{"Rahim Uddin", "Teams won't sign in", "30 minutes"} {
		if !strings.Contains(p.Message, want) {
			t.Errorf("message lacks %q:\n%s", want, p.Message)
		}
	}
	if p.Script != `Write-Output "hi"` || !strings.Contains(p.Variables, `"profile": "all"`) || !strings.Contains(p.Title, "Clear Teams cache") {
		t.Errorf("prompt = %+v", p)
	}
	e, ok, err := f.r.Store.Get(fixtureRequest)
	if err != nil || !ok {
		t.Fatalf("no entry: %v", err)
	}
	if e.Decision != DecisionAllow || !e.Reported || e.OSUser != `CORP\karim` || e.GraceMinutes != 30 || !e.DecidedAt.Equal(f.now) ||
		e.ScriptSHA256 != "1fd27301a33e81fafd96017bca7eae42ddf740223b5a9d161ca237745078387f" {
		t.Errorf("entry = %+v", e)
	}
	rep := f.server.reported()
	if len(rep) != 1 || rep[0]["p_decision"] != "allow" || rep[0]["p_os_user"] != `CORP\karim` {
		t.Errorf("reports = %v", rep)
	}

	// Decided: not asked again.
	f.now = f.now.Add(3 * time.Hour)
	f.poll(t)
	if f.asker.count() != 1 {
		t.Errorf("asked again after a decision")
	}
}

func TestRunner_Deny(t *testing.T) {
	f := newRunnerFixture(t, "deny")
	f.poll(t)
	e, ok, _ := f.r.Store.Get(fixtureRequest)
	if !ok || e.Decision != DecisionDeny || !e.Reported {
		t.Errorf("entry = %+v, %v", e, ok)
	}
}

func TestRunner_OnlyTheOwnerAtTheConsole(t *testing.T) {
	f := newRunnerFixture(t, "allow")
	f.asker.user = `CORP\rahim`
	f.poll(t)
	f.asker.session = "" // nobody at the console
	f.poll(t)
	if f.asker.count() != 0 {
		t.Errorf("asked %d times, want none for a non-owner or an empty console", f.asker.count())
	}
	if _, ok, _ := f.r.Store.Get(fixtureRequest); ok {
		t.Error("a decision was recorded without the owner")
	}
}

func TestRunner_DismissReasksAfter2hOrNextSession(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	f.poll(t)
	f.now = f.now.Add(time.Hour)
	f.poll(t)
	if f.asker.count() != 1 {
		t.Fatalf("asked %d times within 2 h, want 1", f.asker.count())
	}
	f.now = f.now.Add(time.Hour)
	f.poll(t)
	if f.asker.count() != 2 {
		t.Fatalf("asked %d times after 2 h, want 2", f.asker.count())
	}
	f.asker.session = "2" // signed in again
	f.poll(t)
	if f.asker.count() != 3 {
		t.Fatalf("asked %d times in a new session, want 3", f.asker.count())
	}
	if _, ok, _ := f.r.Store.Get(fixtureRequest); ok {
		t.Error("a dismiss was recorded as a decision")
	}
}

func TestRunner_BytesDontMatch_NotShown(t *testing.T) {
	f := newRunnerFixture(t, "allow")
	f.server.requests = strings.Replace(f.server.requests, `Write-Output \"hi\"`, `Write-Output \"pwned\"`, 1)
	f.poll(t)
	if f.asker.count() != 0 {
		t.Error("a request whose script doesn't match script_sha256 was shown")
	}
}

func TestRunner_ReportRetriedThenDiscarded(t *testing.T) {
	f := newRunnerFixture(t, "allow")
	f.server.reportErr = errors.New("network down")
	f.poll(t)
	if e, ok, _ := f.r.Store.Get(fixtureRequest); !ok || e.Reported {
		t.Fatalf("entry = %+v, %v; want kept, unreported", e, ok)
	}

	f.server.reportErr = nil
	f.poll(t)
	if e, _, _ := f.r.Store.Get(fixtureRequest); !e.Reported {
		t.Fatal("the decision wasn't resent")
	}
	if f.asker.count() != 1 {
		t.Errorf("asked %d times, want 1", f.asker.count())
	}

	// A final refusal discards the entry, so nothing runs on it.
	g := newRunnerFixture(t, "allow")
	g.server.reportErr = &supabase.APIError{Status: 400, Code: "22023", Message: "hash_mismatch"}
	g.poll(t)
	if _, ok, _ := g.r.Store.Get(fixtureRequest); ok {
		t.Error("an entry the server refused as hash_mismatch was kept")
	}
}

func TestRunner_Disabled(t *testing.T) {
	f := newRunnerFixture(t, "allow")
	f.r.Enabled = func() bool { return false }
	f.poll(t)
	if f.server.fetches != 0 || f.asker.count() != 0 {
		t.Errorf("disabled runner fetched %d times, asked %d", f.server.fetches, f.asker.count())
	}
}

func TestRunner_ConfirmPhase(t *testing.T) {
	q := Request{Phase: PhaseConfirm, Command: Command{Name: "Clear Teams cache"}, ApprovedBy: &Person{Name: "Rahim"}}
	if got := promptTitle(&q); !strings.Contains(got, "now?") {
		t.Errorf("title = %q", got)
	}
	if got := promptMessage(&q, 45); !strings.Contains(got, "You requested \"Clear Teams cache\", approved by Rahim") || !strings.Contains(got, "45 minutes") {
		t.Errorf("message = %q", got)
	}
}
