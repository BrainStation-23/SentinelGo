package session

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/consent/dialog"
	"sentinelgo/internal/dlp/ipc"
)

// ShowMessage reaches every helper with the whole message and comes back
// with what the user did (#600): the button and when, closed, no answer by
// the timeout, or why the dialog couldn't be shown.
func TestShowMessage(t *testing.T) {
	want := ipc.ShowMessage{Title: "Restart tonight", Message: "Save your work", Level: ipc.LevelWarning,
		Buttons: []string{"OK", "Remind me"}, TimeoutSeconds: 60}
	for _, tc := range []struct {
		name    string
		show    func(context.Context, ipc.ShowMessage) (string, error)
		outcome string
		choice  string
		errHas  string
	}{
		{"answered", func(_ context.Context, m ipc.ShowMessage) (string, error) {
			if m.Title != want.Title || m.Message != want.Message || m.Level != want.Level ||
				!slices.Equal(m.Buttons, want.Buttons) || m.TimeoutSeconds != want.TimeoutSeconds {
				return "", errors.New("the helper got a different message")
			}
			return "Remind me", nil
		}, ipc.MessageAnswered, "Remind me", ""},
		{"closed", func(context.Context, ipc.ShowMessage) (string, error) { return "", nil }, ipc.MessageClosed, "", ""},
		{"timeout", func(context.Context, ipc.ShowMessage) (string, error) { return "", dialog.ErrNoAnswer }, ipc.MessageTimeout, "", ""},
		{"dialog failed", func(context.Context, ipc.ShowMessage) (string, error) {
			return "", errors.New("zenity: exit status 255")
		}, "", "", "exit status 255"},
		{"can't show", nil, "", "", "can't show a modal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := testAddress(t)
			hub := NewHub(addr, &recordingSink{})
			hub.Apply(context.Background(), nil)
			t.Cleanup(hub.Stop)
			startHelperWith(t, HelperOptions{Addr: addr, ShowMessage: tc.show})
			eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })

			before := time.Now().UTC()
			res := hub.ShowMessage(context.Background(), want)
			if len(res) != 1 || res[0].Err != "" || res[0].User == "" {
				t.Fatalf("ShowMessage = %+v", res)
			}
			a := res[0].Answer
			if a.Outcome != tc.outcome || a.Choice != tc.choice {
				t.Errorf("answer = %+v, want %s %q", a, tc.outcome, tc.choice)
			}
			if (tc.errHas == "") != (a.Error == "") || !strings.Contains(a.Error, tc.errHas) {
				t.Errorf("error = %q, want %q", a.Error, tc.errHas)
			}
			if answered := a.Outcome == ipc.MessageAnswered; answered == a.AnsweredAt.IsZero() || (answered && a.AnsweredAt.Before(before.Add(-time.Second))) {
				t.Errorf("answered_at = %v", a.AnsweredAt)
			}
		})
	}
}

// With no helpers there are no results; a helper that doesn't answer in
// time (an older one ignores the message) is reported, not waited on.
func TestShowMessage_NoAnswer(t *testing.T) {
	addr := testAddress(t)
	hub := NewHub(addr, &recordingSink{})
	hub.Apply(context.Background(), nil)
	t.Cleanup(hub.Stop)
	if res := hub.ShowMessage(context.Background(), ipc.ShowMessage{Title: "t"}); len(res) != 0 {
		t.Errorf("no helpers: %+v", res)
	}

	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	startHelperWith(t, HelperOptions{Addr: addr, ShowMessage: func(ctx context.Context, _ ipc.ShowMessage) (string, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return "", dialog.ErrNoAnswer
	}})
	eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res := hub.ShowMessage(ctx, ipc.ShowMessage{Title: "t", TimeoutSeconds: 3600})
	if len(res) != 1 || !strings.Contains(res[0].Err, "no answer") {
		t.Errorf("unanswered = %+v", res)
	}
}

// The helper closes the dialog after the message's timeout, and never
// keeps one open longer than the cap.
func TestMessageWait(t *testing.T) {
	for secs, want := range map[int]time.Duration{
		60: time.Minute, 0: maxMessageWait, -5: maxMessageWait, 999999: maxMessageWait,
	} {
		if got := messageWait(ipc.ShowMessage{TimeoutSeconds: secs}); got != want {
			t.Errorf("messageWait(%d s) = %v, want %v", secs, got, want)
		}
	}
}
