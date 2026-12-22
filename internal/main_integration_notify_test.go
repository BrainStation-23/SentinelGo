package internal

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/buildflavor/flavortest"
	"sentinelgo/internal/dlp"
	"sentinelgo/internal/dlp/channel"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/policy"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/scheduler"
	"sentinelgo/internal/service/task/native"
	"sentinelgo/internal/taskstore"
)

// Tests never start helpers on the machine running them.
func init() {
	newSessions = func(channel.EventSink) session.Service { return &fakeSessions{} }
}

// fakeSessions stands in for the session helper service.
type fakeSessions struct {
	mu       sync.Mutex
	applied  []*policy.Compiled // nil entries: "no policy"
	stops    int
	notified []ipc.Notify
	messages []ipc.ShowMessage
	answers  []session.MessageResult
	results  []session.NotifyResult
	infos    []session.Info
}

func (f *fakeSessions) Apply(_ context.Context, p *policy.Compiled) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, p)
}

func (f *fakeSessions) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops++
}

func (f *fakeSessions) Sessions() []session.Info {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.infos
}

func (f *fakeSessions) Notify(_ context.Context, n ipc.Notify) []session.NotifyResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notified = append(f.notified, n)
	return f.results
}

func (f *fakeSessions) NotifySession(context.Context, string, ipc.Notify) error {
	return session.ErrNoHelper
}

func (f *fakeSessions) SessionReadiness(string) (string, bool) { return "", false }

func (f *fakeSessions) AskOverride(context.Context, string, ipc.AskOverride) (ipc.OverrideAnswer, error) {
	return ipc.OverrideAnswer{}, session.ErrNoHelper
}

func (f *fakeSessions) OpenProfile(context.Context, string, ipc.OpenProfile) error {
	return session.ErrNoHelper
}

func (f *fakeSessions) OpenURL(context.Context, string, ipc.OpenURL) error {
	return session.ErrNoHelper
}

func (f *fakeSessions) OfferEnroll(context.Context, string, ipc.OfferEnroll) (bool, error) {
	return false, session.ErrNoHelper
}

func (f *fakeSessions) AskConsent(context.Context, string, ipc.AskConsent) (string, error) {
	return "", session.ErrNoHelper
}

func (f *fakeSessions) AskConnect(context.Context, ipc.AskConnect) (string, error) {
	return "", session.ErrNoHelper
}

func (f *fakeSessions) SetTray(string, ipc.Tray) error { return session.ErrNoHelper }

func (f *fakeSessions) OnTrayOpen(func(string)) {}

// The service installs the mdm-enroll hook with the helpers and removes it
// at Stop (#350). Here the device has no MDM collector, so the hook answers
// unsupported_os rather than "unavailable".
func TestMDMEnrollHookInstalled(t *testing.T) {
	flavortest.Require(t, buildflavor.MDMEnroll, "mdm-enroll")
	cfg := miTestConfig(t)
	mi := NewMainIntegrationWith(cfg, scheduler.NewScheduler())
	mi.startDLP(context.Background())
	// On a Mac the profile path waits for an active user within the task's
	// deadline (#545); a short one keeps the test from waiting.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := native.Find("mdm-enroll").Run(ctx, cfg, taskstore.Task{})
	if runtime.GOOS == "linux" && (err == nil || !strings.Contains(err.Error(), "unsupported_os")) {
		t.Errorf("mdm-enroll with the hook installed: %v", err)
	}
	_ = mi.Stop()
	if _, err := native.Find("mdm-enroll").Run(context.Background(), cfg, taskstore.Task{}); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("mdm-enroll after Stop: %v", err)
	}
}

// The helpers run, and notify-user reaches them, whatever DLP's state: off
// in config.json, or on without a policy (#301).
func TestNotifyUser_WithoutDLP(t *testing.T) {
	flavortest.Require(t, buildflavor.NotifyUser, "notify-user")
	for _, tc := range []struct {
		name       string
		dlpEnabled bool
		state      dlp.State
	}{
		{"dlp_enabled false", false, dlp.StateDisabledLocal},
		{"no policy", true, dlp.StateNoPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := miTestConfig(t)
			cfg.DLPEnabled = tc.dlpEnabled
			mi := NewMainIntegrationWith(cfg, scheduler.NewScheduler())
			mi.startDLP(context.Background())
			t.Cleanup(func() { _ = mi.Stop() })
			if got := mi.dlpManager.State(); got != tc.state {
				t.Fatalf("DLP state = %s, want %s", got, tc.state)
			}
			fs := mi.sessions.(*fakeSessions)
			fs.results = []session.NotifyResult{{User: "alice", SessionID: "501"}}
			fs.infos = []session.Info{
				{User: "alice", State: "idle", SessionID: "501", Capabilities: map[string]string{"clipboard": "supported"}},
				{User: "bob", State: "start_failed", SessionID: "502", LastError: "launchctl bootstrap: exit status 5"},
			}

			task := taskstore.Task{Payload: map[string]interface{}{"title": "Reboot", "message": "Tonight at 22:00", "level": "critical"}}
			note, err := native.Find("notify-user").Run(context.Background(), cfg, task)
			if err != nil {
				t.Fatal(err)
			}
			want := "Shown to 1 session (alice); no session helper connected for bob (start_failed: launchctl bootstrap: exit status 5)"
			if note != want {
				t.Errorf("note = %q, want %q", note, want)
			}
			fs.mu.Lock()
			defer fs.mu.Unlock()
			if len(fs.applied) == 0 || fs.applied[0] != nil {
				t.Errorf("helpers not started without a policy: %v", fs.applied)
			}
			if fs.stops != 0 {
				t.Errorf("DLP being off stopped the helpers (%d stops)", fs.stops)
			}
			if len(fs.notified) != 1 || fs.notified[0].Title != "Reboot" || fs.notified[0].Level != ipc.LevelCritical {
				t.Errorf("notified = %+v", fs.notified)
			}
		})
	}
}

// Stop removes the hook and stops the helpers, once.
func TestNotifyUser_StopRemovesHook(t *testing.T) {
	flavortest.Require(t, buildflavor.NotifyUser, "notify-user")
	cfg := miTestConfig(t)
	cfg.DLPEnabled = false
	mi := NewMainIntegrationWith(cfg, scheduler.NewScheduler())
	mi.startDLP(context.Background())
	fs := mi.sessions.(*fakeSessions)
	if err := mi.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := mi.Stop(); err != nil {
		t.Fatal(err)
	}
	if fs.stops != 1 {
		t.Errorf("helpers stopped %d times, want 1", fs.stops)
	}
	task := taskstore.Task{Payload: map[string]interface{}{"title": "t", "message": "m"}}
	if _, err := native.Find("notify-user").Run(context.Background(), cfg, task); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("after Stop: err = %v", err)
	}
}

// Nobody signed in: the task fails and nothing is kept for later.
func TestNotifyUser_NoUser(t *testing.T) {
	flavortest.Require(t, buildflavor.NotifyUser, "notify-user")
	cfg := miTestConfig(t)
	mi := NewMainIntegrationWith(cfg, scheduler.NewScheduler())
	mi.startDLP(context.Background())
	t.Cleanup(func() { _ = mi.Stop() })
	task := taskstore.Task{Payload: map[string]interface{}{"title": "t", "message": "m"}}
	_, err := native.Find("notify-user").Run(context.Background(), cfg, task)
	if err == nil || err.Error() != "no user is signed in; nothing was shown" {
		t.Errorf("err = %v", err)
	}
}

func (f *fakeSessions) ShowMessage(_ context.Context, m ipc.ShowMessage) []session.MessageResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.messages = append(f.messages, m)
	return f.answers
}

// notify-user's modal mode reaches every helper with the message, buttons
// and timeout, and the note has each user's answer (#600); Stop removes the
// hook.
func TestNotifyUser_Modal(t *testing.T) {
	flavortest.Require(t, buildflavor.NotifyUser, "notify-user")
	cfg := miTestConfig(t)
	mi := NewMainIntegrationWith(cfg, scheduler.NewScheduler())
	mi.startDLP(context.Background())
	t.Cleanup(func() { _ = mi.Stop() })
	at := time.Date(2026, 12, 2, 14, 32, 0, 0, time.Local)
	fs := mi.sessions.(*fakeSessions)
	fs.answers = []session.MessageResult{
		{User: "alice", SessionID: "501", Answer: ipc.MessageAnswer{Outcome: ipc.MessageAnswered, Choice: "Save now", AnsweredAt: at}},
		{User: "bob", SessionID: "502", Answer: ipc.MessageAnswer{Outcome: ipc.MessageTimeout}},
		{User: "carol", SessionID: "503", Answer: ipc.MessageAnswer{Outcome: ipc.MessageClosed}},
		{User: "dave", SessionID: "504", Err: "the session helper disconnected"},
	}
	fs.infos = []session.Info{
		{User: "alice", SessionID: "501"}, {User: "bob", SessionID: "502"}, {User: "carol", SessionID: "503"}, {User: "dave", SessionID: "504"},
		{User: "erin", State: "starting", SessionID: "505"},
	}

	task := taskstore.Task{Payload: map[string]interface{}{"title": "Restart", "message": "Tonight at 22:00", "level": "warning",
		"mode": "modal", "buttons": []interface{}{"Save now", "Later"}, "timeout_minutes": float64(5)}}
	note, err := native.Find("notify-user").Run(context.Background(), cfg, task)
	if err != nil {
		t.Fatal(err)
	}
	want := "alice: acknowledged (Save now) at 14:32; bob: no answer in 5 min; carol: closed; dave: not shown: the session helper disconnected; no session helper connected for erin (starting)"
	if note != want {
		t.Errorf("note = %q\nwant   %q", note, want)
	}
	fs.mu.Lock()
	got := fs.messages
	fs.mu.Unlock()
	if len(got) != 1 || got[0].Title != "Restart" || got[0].Level != ipc.LevelWarning || strings.Join(got[0].Buttons, "|") != "Save now|Later" || got[0].TimeoutSeconds != 300 {
		t.Errorf("messages = %+v", got)
	}

	_ = mi.Stop()
	if _, err := native.Find("notify-user").Run(context.Background(), cfg, task); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("modal after Stop: err = %v", err)
	}
}
