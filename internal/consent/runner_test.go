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

	"sentinelgo/internal/consent/dialog"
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

// A path script is downloaded and checked like an inline one: shown when the
// bytes match, never when the download fails or nothing can download it.
func TestRunner_PathScript(t *testing.T) {
	body := `Write-Output "hi"`
	withPath := func(f *runnerFixture) {
		f.server.requests = strings.Replace(f.server.requests, `"body": "Write-Output \"hi\""`, `"path": "commands/c1/requests/r1-clear-teams.ps1"`, 1)
	}

	f := newRunnerFixture(t, "allow")
	withPath(f)
	var asked string
	f.r.Download = func(_ context.Context, p string) ([]byte, error) { asked = p; return []byte(body), nil }
	f.poll(t)
	if f.asker.count() != 1 || asked != "commands/c1/requests/r1-clear-teams.ps1" || f.asker.asks[0].Script != body {
		t.Fatalf("asked %d times, download %q", f.asker.count(), asked)
	}

	for name, dl := range map[string]func(context.Context, string) ([]byte, error){
		"download fails": func(context.Context, string) ([]byte, error) { return nil, errors.New("404") },
		"no downloader":  nil,
		"other bytes":    func(context.Context, string) ([]byte, error) { return []byte(body + "\n"), nil },
	} {
		g := newRunnerFixture(t, "allow")
		withPath(g)
		g.r.Download = dl
		g.poll(t)
		if g.asker.count() != 0 {
			t.Errorf("%s: the request was shown", name)
		}
	}
}

func TestPromptTextFallbacks(t *testing.T) {
	for _, tc := range []struct {
		p    Person
		want string
	}{
		{Person{Name: "Rahim", Email: "r@x"}, "Rahim (r@x)"}, {Person{Name: "Rahim"}, "Rahim"}, {Person{Email: "r@x"}, "r@x"}, {Person{}, "IT"},
	} {
		if got := person(tc.p); got != tc.want {
			t.Errorf("person(%+v) = %q, want %q", tc.p, got, tc.want)
		}
	}
	if got := commandName(&Request{Command: Command{Slug: "clear-teams-cache"}}); got != "clear-teams-cache" {
		t.Errorf("commandName without a name = %q", got)
	}
	if got := prettyJSON("not json"); got != "not json" {
		t.Errorf("prettyJSON(invalid) = %q", got)
	}
	if got := prettyJSON(`{"a":1}`); !strings.Contains(got, "\n  \"a\": 1") {
		t.Errorf("prettyJSON = %q", got)
	}
	q := Request{Command: Command{Name: "X"}}
	if got := promptMessage(&q, 0); !strings.Contains(got, "IT asks to run") || !strings.Contains(got, "30 minutes") {
		t.Errorf("message = %q", got)
	}
}

// The dialog also gets the request's parts, for Windows' layout (#595);
// times are shown in this device's time zone.
func TestRunner_PromptDetails(t *testing.T) {
	f := newRunnerFixture(t, "allow")
	f.poll(t)
	if f.asker.count() != 1 {
		t.Fatalf("asked %d times", f.asker.count())
	}
	d := f.asker.asks[0].Details
	if d == nil {
		t.Fatal("no Details")
	}
	at := time.Date(2026, 12, 1, 14, 1, 40, 0, time.UTC).Local().Format("2 Jan 2006, 15:04")
	exp := time.Date(2026, 12, 4, 14, 1, 40, 0, time.UTC).Local().Format("2 Jan 2006, 15:04")
	want := dialog.Details{
		Command: "Clear Teams cache", Description: "Clears the Microsoft Teams cache for every user profile.",
		Phase: PhaseApprove, RequestedBy: "Rahim Uddin", RequestedByEmail: "rahim@example.com",
		Reason: "Teams won't sign in", RequestedAt: at, ExpiresAt: exp, GraceMinutes: 30,
		ScriptName:   "clear-teams.ps1",
		ScriptSHA256: "1fd27301a33e81fafd96017bca7eae42ddf740223b5a9d161ca237745078387f",
	}
	if *d != want {
		t.Errorf("Details =\n%+v\nwant\n%+v", *d, want)
	}
	if got := displayTime("not a time"); got != "" {
		t.Errorf("displayTime(invalid) = %q", got)
	}
}
