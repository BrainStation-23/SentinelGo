package session

import (
	"context"
	"errors"
	"strings"
	"testing"

	"sentinelgo/internal/dlp/ipc"
)

// AskConsent reaches the session's helper with the whole request and comes
// back with the owner's choice (#581). A helper that can't ask, or whose
// dialog failed, answers with an error; anything but allow or deny is a
// dismiss.
func TestAskConsent(t *testing.T) {
	want := ipc.AskConsent{Title: "IT request", Message: "M", Script: "Write-Output \"hi\"", Variables: `{"a":1}`}
	for _, tc := range []struct {
		name   string
		ask    func(context.Context, ipc.AskConsent) (string, error)
		want   string
		errHas string
	}{
		{"allow", func(_ context.Context, a ipc.AskConsent) (string, error) {
			if a.Title != want.Title || a.Message != want.Message || a.Script != want.Script || a.Variables != want.Variables {
				return "deny", nil
			}
			return ipc.ConsentAllow, nil
		}, ipc.ConsentAllow, ""},
		{"deny", func(context.Context, ipc.AskConsent) (string, error) { return ipc.ConsentDeny, nil }, ipc.ConsentDeny, ""},
		{"closed", func(context.Context, ipc.AskConsent) (string, error) { return "whatever", nil }, ipc.ConsentDismiss, ""},
		{"dialog failed", func(context.Context, ipc.AskConsent) (string, error) {
			return ipc.ConsentAllow, errors.New("powershell: exit status 1")
		}, "", "exit status 1"},
		{"can't ask", nil, "", "can't ask for consent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := testAddress(t)
			hub := NewHub(addr, &recordingSink{})
			hub.Apply(context.Background(), nil)
			t.Cleanup(hub.Stop)
			startHelperWith(t, HelperOptions{Addr: addr, AskConsent: tc.ask})
			eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })

			got, err := hub.AskConsent(context.Background(), hub.Sessions()[0].SessionID, want)
			if got != tc.want {
				t.Errorf("choice = %q, want %q", got, tc.want)
			}
			if (tc.errHas == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.errHas)) {
				t.Errorf("err = %v, want %q", err, tc.errHas)
			}
		})
	}

	hub := NewHub(testAddress(t), &recordingSink{})
	if _, err := hub.AskConsent(context.Background(), "nobody", ipc.AskConsent{}); !errors.Is(err, ErrNoHelper) {
		t.Errorf("no helper: %v", err)
	}
}
