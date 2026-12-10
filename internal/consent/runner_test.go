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
	fetchErr  error
	reports   []map[string]any
	fetches   int
}

func (s *serverFake) RPC(_ context.Context, fn string, params, out any, _ ...supabase.CallOption) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch fn {
	case GetRequestsRPC:
		s.fetches++
		if s.fetchErr != nil {
			return s.fetchErr
		}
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
	if got := promptMessage(&q, 45, ""); !strings.Contains(got, "You requested \"Clear Teams cache\", approved by Rahim") || !strings.Contains(got, "45 minutes") {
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
	if got := promptMessage(&q, 0, ""); !strings.Contains(got, "IT asks to run") || !strings.Contains(got, "30 minutes") {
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

// lockFake is the console's lock screen, as Runner.Locked sees it.
type lockFake struct {
	mu     sync.Mutex
	locked bool
	known  bool
	looks  int
}

func (l *lockFake) Locked(string) (bool, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.looks++
	return l.locked, l.known
}

func (l *lockFake) set(locked bool) {
	l.mu.Lock()
	l.locked, l.known = locked, true
	l.mu.Unlock()
}

// Nobody is asked behind a lock screen, and the owner is asked again as
// soon as they unlock, without waiting the 2 h (#581 item 3).
func TestRunner_LockedNotAsked_UnlockReasks(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	lock := &lockFake{}
	f.r.Locked = lock.Locked

	lock.set(true)
	f.poll(t)
	if f.asker.count() != 0 {
		t.Fatalf("asked %d times behind the lock screen", f.asker.count())
	}
	lock.set(false)
	f.poll(t)
	if f.asker.count() != 1 {
		t.Fatalf("asked %d times after unlocking, want 1", f.asker.count())
	}

	// Locked and unlocked again within the 2 h: asked again.
	f.now = f.now.Add(10 * time.Minute)
	lock.set(true)
	f.poll(t)
	f.now = f.now.Add(10 * time.Minute)
	lock.set(false)
	f.poll(t)
	if f.asker.count() != 2 {
		t.Fatalf("asked %d times after the second unlock, want 2", f.asker.count())
	}
	// Still unlocked: no further asks within the 2 h.
	f.now = f.now.Add(10 * time.Minute)
	f.poll(t)
	if f.asker.count() != 2 {
		t.Fatalf("asked %d times without a lock in between, want 2", f.asker.count())
	}
}

// What the OS can't tell counts as unlocked.
func TestRunner_LockUnknownAsks(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	f.r.Locked = func(string) (bool, bool) { return true, false }
	f.poll(t)
	if f.asker.count() != 1 {
		t.Fatalf("asked %d times when the lock state is unknown, want 1", f.asker.count())
	}
}

// On macOS and Linux the session ID is the uid, the same at every sign-in:
// signing out and in again still asks at once.
func TestRunner_SignInAgainSameSessionIDReasks(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	f.poll(t)
	f.now = f.now.Add(10 * time.Minute)
	f.asker.session = "" // signed out
	f.poll(t)
	f.now = f.now.Add(10 * time.Minute)
	f.asker.session = "1" // signed in again
	f.poll(t)
	if f.asker.count() != 2 {
		t.Fatalf("asked %d times, want 2", f.asker.count())
	}
}

// Watch looks at the console only while requests wait, and an unlock it sees
// fetches and asks at once.
func TestRunner_WatchAsksOnUnlock(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	lock := &lockFake{}
	f.r.Locked = lock.Locked
	ctx := context.Background()

	f.r.watchOnce(ctx)
	if lock.looks != 0 || f.server.fetches != 0 {
		t.Fatalf("watched before any poll: %d looks, %d fetches", lock.looks, f.server.fetches)
	}

	lock.set(true)
	f.poll(t) // a request waits; the owner is locked out
	if f.asker.count() != 0 {
		t.Fatal("asked behind the lock screen")
	}
	f.r.watchOnce(ctx) // still locked: nothing
	f.r.Wait()
	if f.server.fetches != 1 || f.asker.count() != 0 {
		t.Fatalf("still locked: %d fetches, %d asks", f.server.fetches, f.asker.count())
	}

	lock.set(false)
	f.r.watchOnce(ctx)
	f.r.Wait()
	if f.server.fetches != 2 || f.asker.count() != 1 {
		t.Fatalf("after unlock: %d fetches, %d asks; want 2, 1", f.server.fetches, f.asker.count())
	}
	f.r.watchOnce(ctx) // still there: no new poll
	f.r.Wait()
	if f.server.fetches != 2 {
		t.Fatalf("polled again without a return to the console: %d fetches", f.server.fetches)
	}

	// Nothing waits any more: Watch stops looking.
	f.server.requests = `{"requests":[],"grace_minutes":30}`
	f.poll(t)
	looks := lock.looks
	f.r.watchOnce(ctx)
	if lock.looks != looks {
		t.Error("looked at the console with no request waiting")
	}
}

func TestRunner_WatchStopsWithContext(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.r.Watch(ctx, time.Millisecond); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch didn't return after cancel")
	}
}

// badgeAsker is an askerFake that also shows the badge.
type badgeAsker struct {
	*askerFake
	bmu    sync.Mutex
	badges []badgeCall
	err    error
}

type badgeCall struct {
	session string
	count   int
	tip     string
}

func (b *badgeAsker) Badge(sessionID string, count int, tooltip string) error {
	b.bmu.Lock()
	defer b.bmu.Unlock()
	b.badges = append(b.badges, badgeCall{sessionID, count, tooltip})
	return b.err
}

func (b *badgeAsker) last() badgeCall {
	b.bmu.Lock()
	defer b.bmu.Unlock()
	if len(b.badges) == 0 {
		return badgeCall{}
	}
	return b.badges[len(b.badges)-1]
}

func withBadge(f *runnerFixture) *badgeAsker {
	b := &badgeAsker{askerFake: f.asker}
	f.r.Asker = b
	return b
}

// The badge counts the owner's undecided requests in the console session,
// names the command, and drops to 0 once the owner decides.
func TestRunner_Badge(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	b := withBadge(f)
	f.poll(t)
	if got := b.last(); got.session != "1" || got.count != 1 || !strings.Contains(got.tip, "Clear Teams cache") {
		t.Fatalf("badge = %+v", got)
	}

	f.asker.choice = "allow"
	f.now = f.now.Add(ReaskAfter)
	f.poll(t)
	if got := b.last(); got.count != 0 || got.tip != "" {
		t.Errorf("badge after the decision = %+v", got)
	}
}

// Someone else at the console sees no badge; the previous session's badge
// is removed when the console changes.
func TestRunner_BadgeFollowsTheConsole(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	b := withBadge(f)
	f.poll(t)
	f.asker.session, f.asker.user = "2", `CORP\rahim`
	f.poll(t)
	b.bmu.Lock()
	calls := append([]badgeCall(nil), b.badges...)
	b.bmu.Unlock()
	if len(calls) < 3 || calls[len(calls)-2] != (badgeCall{"1", 0, ""}) || calls[len(calls)-1].session != "2" || calls[len(calls)-1].count != 0 {
		t.Errorf("badges = %+v", calls)
	}
}

// Behind the lock screen the badge stays as it was; turning consent off
// removes it.
func TestRunner_BadgeLockedAndDisabled(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	b := withBadge(f)
	lock := &lockFake{}
	f.r.Locked = lock.Locked
	f.poll(t)
	n := len(b.badges)
	lock.set(true)
	f.poll(t)
	if len(b.badges) != n {
		t.Errorf("the badge changed behind the lock screen: %+v", b.last())
	}
	f.r.Enabled = func() bool { return false }
	f.poll(t)
	if got := b.last(); got != (badgeCall{"1", 0, ""}) {
		t.Errorf("badge after disabling = %+v", got)
	}
}

func TestBadgeTooltip(t *testing.T) {
	for _, tc := range []struct {
		count int
		title string
		want  string
	}{
		{0, "x", ""},
		{1, "Clear Teams cache", `SentinelGo: IT request waiting for you: "Clear Teams cache"`},
		{1, "", "SentinelGo: an IT request is waiting for you"},
		{3, "x", "SentinelGo: 3 IT requests are waiting for you"},
	} {
		if got := badgeTooltip(tc.count, tc.title); got != tc.want {
			t.Errorf("badgeTooltip(%d, %q) = %q", tc.count, tc.title, got)
		}
	}
}

// A click on the badge in the console session asks again at once, once per
// openGap; a click from another session, or behind the lock screen, doesn't.
func TestRunner_Open(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	withBadge(f)
	ctx := context.Background()
	f.poll(t)
	f.now = f.now.Add(time.Minute)

	f.r.Open(ctx, "2") // not the console
	f.r.Wait()
	if f.asker.count() != 1 {
		t.Fatalf("a click from another session asked: %d", f.asker.count())
	}
	f.r.Open(ctx, "1")
	f.r.Wait()
	if f.asker.count() != 2 {
		t.Fatalf("a click didn't ask again: %d", f.asker.count())
	}
	f.now = f.now.Add(time.Second)
	f.r.Open(ctx, "1") // within openGap
	f.r.Wait()
	if f.asker.count() != 2 || f.server.fetches != 2 {
		t.Fatalf("a second click within %v: %d asks, %d fetches", openGap, f.asker.count(), f.server.fetches)
	}

	lock := &lockFake{}
	f.r.Locked = lock.Locked
	lock.set(true)
	f.poll(t)
	f.now = f.now.Add(time.Minute)
	f.r.Open(ctx, "1")
	f.r.Wait()
	if f.asker.count() != 2 {
		t.Errorf("a click behind the lock screen asked: %d", f.asker.count())
	}
}

func (f *runnerFixture) setFetchErr(err error) {
	f.server.mu.Lock()
	f.server.fetchErr = err
	f.server.mu.Unlock()
}

func (f *runnerFixture) fetches() int {
	f.server.mu.Lock()
	defer f.server.mu.Unlock()
	return f.server.fetches
}

// A fetch that fails leaves everything as it was: no ask, the badge kept,
// and a click or an unlock just logs it.
func TestRunner_FetchFails(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	b := withBadge(f)
	lock := &lockFake{}
	f.r.Locked = lock.Locked
	f.poll(t)
	badges := len(b.badges)

	f.setFetchErr(errors.New("network down"))
	if err := f.r.Poll(context.Background()); err == nil {
		t.Fatal("Poll hid a failed fetch")
	}
	f.now = f.now.Add(time.Minute)
	f.r.Open(context.Background(), "1")
	lock.set(true)
	_, _, _, _ = f.r.observe()
	lock.set(false)
	f.r.watchOnce(context.Background())
	f.r.Wait()
	if f.asker.count() != 1 || len(b.badges) != badges {
		t.Errorf("after failed fetches: %d asks, %d badges (was %d)", f.asker.count(), len(b.badges), badges)
	}
}

// A badge the session can't show is logged, and asking goes on.
func TestRunner_BadgeFails(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	b := withBadge(f)
	b.err = errors.New("no session helper")
	f.poll(t)
	if f.asker.count() != 1 {
		t.Errorf("asked %d times with a failing badge", f.asker.count())
	}
}

// Watch's ticker drives watchOnce: a return to the console polls.
func TestRunner_WatchTicks(t *testing.T) {
	f := newRunnerFixture(t, "dismiss")
	lock := &lockFake{}
	f.r.Locked = lock.Locked
	lock.set(true)
	f.poll(t) // a request waits behind the lock screen
	lock.set(false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.r.Watch(ctx, time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for f.fetches() < 2 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("Watch didn't poll after the unlock")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	f.r.Wait()
	if f.asker.count() != 1 {
		t.Errorf("asked %d times after the unlock, want 1", f.asker.count())
	}
}

// Every prompt names the console that asks (#623 review): a console
// download's address isn't covered by the package's signature.
func TestPrompt_NamesConsole(t *testing.T) {
	q := Request{RequestID: "r1", Phase: PhaseApprove, RequestedBy: Person{Name: "Rahim"}}
	if got := promptMessage(&q, 0, "console.example.com"); !strings.Contains(got, "Console: console.example.com\n") {
		t.Errorf("message doesn't name the console:\n%s", got)
	}
	if got := promptMessage(&q, 0, ""); strings.Contains(got, "Console:") {
		t.Errorf("message names an empty console:\n%s", got)
	}
	if d := promptDetails(&q, 0, "", Hashes{}, "console.example.com"); d.Console != "console.example.com" {
		t.Errorf("details console = %q", d.Console)
	}
}
