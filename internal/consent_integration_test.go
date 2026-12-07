package internal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"sentinelgo/internal/consent"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/mdmenroll"
)

// consentSessions is fakeSessions with a helper that answers consent.
type consentSessions struct {
	*fakeSessions
	got    ipc.AskConsent
	sessID string
	choice string
}

func (c *consentSessions) AskConsent(_ context.Context, sessionID string, a ipc.AskConsent) (string, error) {
	c.got, c.sessID = a, sessionID
	return c.choice, nil
}

func setConsole(t *testing.T, id string, ok bool) {
	t.Helper()
	old := consoleSession
	consoleSession = func() (mdmenroll.Session, bool) { return mdmenroll.Session{ID: id}, ok }
	t.Cleanup(func() { consoleSession = old })
}

// The asker reports the console session's user as the session service
// knows it (the OS identity of the helper's connection), and only for a
// connected helper.
func TestConsentAsker_ConsoleUser(t *testing.T) {
	mi := &MainIntegration{}
	a := consentAsker{mi: mi}
	setConsole(t, "1", true)
	if _, _, ok := a.ConsoleUser(); ok {
		t.Fatal("no session service: want no console user")
	}

	mi.sessions = &fakeSessions{infos: []session.Info{
		{SessionID: "1", User: `CORP\karim`, Capabilities: map[string]string{}},
		{SessionID: "2", User: `CORP\rahim`}, // starting, not connected
	}}
	if id, user, ok := a.ConsoleUser(); !ok || id != "1" || user != `CORP\karim` {
		t.Errorf("ConsoleUser = %q, %q, %v", id, user, ok)
	}
	setConsole(t, "2", true)
	if _, _, ok := a.ConsoleUser(); ok {
		t.Error("a helper that isn't connected can't be asked")
	}
	setConsole(t, "", false)
	if _, _, ok := a.ConsoleUser(); ok {
		t.Error("nobody at the console: want no user")
	}
}

func TestConsentAsker_Ask(t *testing.T) {
	mi := &MainIntegration{}
	a := consentAsker{mi: mi}
	if _, err := a.Ask(context.Background(), "1", consent.Prompt{}); err != session.ErrNoHelper {
		t.Fatalf("no session service: err = %v", err)
	}
	cs := &consentSessions{fakeSessions: &fakeSessions{}, choice: "allow"}
	mi.sessions = cs
	p := consent.Prompt{ID: "r1", Title: "T", Message: "M", Script: "S", Variables: "V"}
	got, err := a.Ask(context.Background(), "1", p)
	if err != nil || got != "allow" {
		t.Fatalf("Ask = %q, %v", got, err)
	}
	if cs.sessID != "1" || cs.got != (ipc.AskConsent{ID: "r1", Title: "T", Message: "M", Script: "S", Variables: "V"}) {
		t.Errorf("sent %q %+v", cs.sessID, cs.got)
	}
}

func TestDownloadCommandScript(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.EscapedPath()
		_, _ = w.Write([]byte("echo hi"))
	}))
	defer srv.Close()
	cfg := miTestConfig(t)
	cfg.SupabaseURL = srv.URL
	calls := 0
	retry := func(_ context.Context, fn func() error) error { calls++; return fn() }

	got, err := downloadCommandScript(context.Background(), cfg, retry, "commands/c1/requests/r1-clear.ps1")
	if err != nil || string(got) != "echo hi" || calls != 1 {
		t.Fatalf("download = %q, %v (calls %d)", got, err, calls)
	}
	if want := "/storage/v1/object/authenticated/command-scripts/commands/c1/requests/r1-clear.ps1"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
}

// trayingSessions is fakeSessions that records the consent badge.
type trayingSessions struct {
	*fakeSessions
	sessID string
	tray   ipc.Tray
	open   func(string)
}

func (s *trayingSessions) SetTray(sessionID string, t ipc.Tray) error {
	s.sessID, s.tray = sessionID, t
	return nil
}

func (s *trayingSessions) OnTrayOpen(fn func(string)) { s.open = fn }

// The asker shows the badge through the session service; without one it
// says no helper. A click with no consent runner yet does nothing.
func TestConsentAsker_Badge(t *testing.T) {
	mi := &MainIntegration{}
	a := consentAsker{mi: mi}
	if err := a.Badge("1", 2, "tip"); err != session.ErrNoHelper {
		t.Errorf("Badge without sessions = %v", err)
	}
	s := &trayingSessions{fakeSessions: &fakeSessions{}}
	mi.sessions = s
	if err := a.Badge("1", 2, "tip"); err != nil || s.sessID != "1" || s.tray != (ipc.Tray{Count: 2, Tooltip: "tip"}) {
		t.Errorf("Badge = %v, %q %+v", err, s.sessID, s.tray)
	}
	mi.consentTrayOpened("1") // no runner: nothing to do, no panic
}

// The consent prompts name the console the agent enrolled through, else its
// API server.
func TestConsentConsoleHost(t *testing.T) {
	for _, c := range []struct{ console, server, want string }{
		{"https://console.example.com/tenants/blue", "https://api.example.com", "console.example.com"},
		{"", "https://abc.supabase.co", "abc.supabase.co"},
		{"", "", ""},
	} {
		if got := consentConsoleHost(c.console, c.server); got != c.want {
			t.Errorf("consentConsoleHost(%q, %q) = %q, want %q", c.console, c.server, got, c.want)
		}
	}
}
