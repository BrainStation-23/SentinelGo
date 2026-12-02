//go:build !readonly

package native

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/taskstore"
)

func TestParseNotifyMode(t *testing.T) {
	for _, tc := range []struct {
		payload map[string]interface{}
		want    string
		wantErr string
	}{
		{payload: map[string]interface{}{}, want: NotifyModeNotification}, // a console that predates modal mode
		{payload: nil, want: NotifyModeNotification},
		{payload: map[string]interface{}{"mode": nil}, want: NotifyModeNotification},
		{payload: map[string]interface{}{"mode": ""}, want: NotifyModeNotification},
		{payload: map[string]interface{}{"mode": "notification"}, want: NotifyModeNotification},
		{payload: map[string]interface{}{"mode": " Modal "}, want: NotifyModeModal},
		{payload: map[string]interface{}{"mode": "popup"}, wantErr: `payload.mode "popup" is not`},
		{payload: map[string]interface{}{"mode": 1}, wantErr: "payload.mode must be a string"},
	} {
		got, err := parseNotifyMode(tc.payload)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%v: err = %v, want %q", tc.payload, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%v: got %q, %v; want %q", tc.payload, got, err, tc.want)
		}
	}
}

func TestParseModal(t *testing.T) {
	base := func(extra map[string]interface{}) map[string]interface{} {
		p := map[string]interface{}{"title": "Restart", "message": "Tonight", "mode": "modal"}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	for _, tc := range []struct {
		name    string
		extra   map[string]interface{}
		buttons []string
		timeout time.Duration
		wantErr string
	}{
		{name: "defaults", buttons: []string{"OK"}, timeout: 30 * time.Minute},
		{name: "null buttons and timeout", extra: map[string]interface{}{"buttons": nil, "timeout_minutes": nil}, buttons: []string{"OK"}, timeout: 30 * time.Minute},
		{name: "empty list", extra: map[string]interface{}{"buttons": []interface{}{}}, buttons: []string{"OK"}, timeout: 30 * time.Minute},
		{name: "two buttons", extra: map[string]interface{}{"buttons": []interface{}{" Save now ", "Remind\nme"}, "timeout_minutes": float64(240)},
			buttons: []string{"Save now", "Remind me"}, timeout: 240 * time.Minute},
		{name: "one minute", extra: map[string]interface{}{"timeout_minutes": float64(1)}, buttons: []string{"OK"}, timeout: time.Minute},
		{name: "long label cut", extra: map[string]interface{}{"buttons": []interface{}{strings.Repeat("é", 40)}},
			buttons: []string{strings.Repeat("é", maxModalButtonLabel)}, timeout: 30 * time.Minute},
		{name: "three buttons", extra: map[string]interface{}{"buttons": []interface{}{"a", "b", "c"}}, wantErr: "at most 2"},
		{name: "empty label", extra: map[string]interface{}{"buttons": []interface{}{"OK", "  "}}, wantErr: "payload.buttons[1] is empty"},
		{name: "non-string label", extra: map[string]interface{}{"buttons": []interface{}{1}}, wantErr: "payload.buttons[0] must be a string"},
		{name: "same label twice", extra: map[string]interface{}{"buttons": []interface{}{"OK", "OK"}}, wantErr: "repeats"},
		{name: "not a list", extra: map[string]interface{}{"buttons": "OK"}, wantErr: "must be a list"},
		{name: "timeout zero", extra: map[string]interface{}{"timeout_minutes": float64(0)}, wantErr: "from 1 to 240"},
		{name: "timeout too long", extra: map[string]interface{}{"timeout_minutes": float64(241)}, wantErr: "from 1 to 240"},
		{name: "timeout not a number", extra: map[string]interface{}{"timeout_minutes": "30"}, wantErr: "must be a number"},
		{name: "missing message", extra: map[string]interface{}{"message": nil}, wantErr: "payload.message is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := parseModal(base(tc.extra))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(m.Buttons, tc.buttons) || m.Timeout != tc.timeout || m.Title != "Restart" || m.Level != NotifyLevelInfo {
				t.Errorf("got %+v, %v; want buttons %q, timeout %v", m, err, tc.buttons, tc.timeout)
			}
		})
	}

	// A modal keeps a longer message than a toast.
	m, err := parseModal(base(map[string]interface{}{"message": strings.Repeat("x", 2000)}))
	if err != nil || len([]rune(m.Message)) != maxModalMessage {
		t.Errorf("modal message is %d runes, %v", len([]rune(m.Message)), err)
	}
}

func TestModalNote(t *testing.T) {
	defer func(z *time.Location) { modalZone = z }(modalZone)
	modalZone = time.UTC
	at := time.Date(2026, 12, 2, 14, 32, 10, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		results   []ModalResult
		unreached []string
		note      string
		err       string
	}{
		{name: "one acknowledged", results: []ModalResult{
			{User: "alice", Outcome: ModalAnswered, Choice: "OK", AnsweredAt: at},
			{User: "bob", Outcome: ModalTimeout},
			{User: "carol", Outcome: ModalClosed},
		}, note: "alice: acknowledged (OK) at 14:32; bob: no answer in 30 min; carol: closed"},
		{name: "with failures", results: []ModalResult{
			{User: "alice", Outcome: ModalAnswered, Choice: "Later", AnsweredAt: at},
			{User: "bob", Err: "no answer from the session helper (it may run an older agent)"},
		}, unreached: []string{"carol (starting)"},
			note: "alice: acknowledged (Later) at 14:32; bob: not shown: no answer from the session helper (it may run an older agent); no session helper connected for carol (starting)"},
		{name: "timeout everywhere", results: []ModalResult{{User: "alice", Outcome: ModalTimeout}, {User: "bob", Outcome: ModalTimeout}},
			err: "nobody acknowledged: alice: no answer in 30 min; bob: no answer in 30 min"},
		{name: "closed is not acknowledged", results: []ModalResult{{User: "alice", Outcome: ModalClosed}},
			err: "nobody acknowledged: alice: closed"},
		{name: "helpers not connected", unreached: []string{"alice (start_failed)"},
			err: "nobody acknowledged: no session helper connected for alice (start_failed)"},
		{name: "nobody signed in", err: "no user is signed in; nothing was shown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			note, err := modalNote(tc.results, tc.unreached, 30*time.Minute)
			if tc.err != "" {
				if err == nil || err.Error() != tc.err {
					t.Errorf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || note != tc.note {
				t.Errorf("note = %q, %v\nwant   %q", note, err, tc.note)
			}
		})
	}
}

// Modal mode goes to the modal hook, never the notifier; the notification
// mode is unchanged.
func TestNotifyUser_ModalRouting(t *testing.T) {
	h := Find("notify-user")
	t.Cleanup(func() { SetUserNotifier(nil); SetUserModal(nil) })
	notified := 0
	SetUserNotifier(func(context.Context, DesktopNotification) ([]NotifyResult, []string) {
		notified++
		return []NotifyResult{{User: "alice"}}, nil
	})
	modal := map[string]interface{}{"title": "t", "message": "m", "mode": "modal", "level": "critical"}

	SetUserModal(nil)
	if _, err := h.Run(context.Background(), nil, taskstore.Task{Payload: modal}); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("without the hook: err = %v", err)
	}

	var got DesktopModal
	SetUserModal(func(_ context.Context, m DesktopModal) ([]ModalResult, []string) {
		got = m
		return []ModalResult{{User: "alice", Outcome: ModalAnswered, Choice: "OK", AnsweredAt: time.Now()}}, nil
	})
	if note, err := h.Run(context.Background(), nil, taskstore.Task{Payload: modal}); err != nil || !strings.HasPrefix(note, "alice: acknowledged (OK) at ") {
		t.Errorf("modal: note = %q, err = %v", note, err)
	}
	if got.Level != NotifyLevelCritical || !slices.Equal(got.Buttons, []string{"OK"}) || got.Timeout != 30*time.Minute || notified != 0 {
		t.Errorf("hook got %+v, notifier called %d times", got, notified)
	}

	if note, err := h.Run(context.Background(), nil, taskstore.Task{Payload: map[string]interface{}{"title": "t", "message": "m"}}); err != nil || note != "Shown to 1 session (alice)" {
		t.Errorf("notification: note = %q, err = %v", note, err)
	}
}

// The executor's deadline comes from the same timeout_minutes: the dialogs
// close early enough for the note to be reported, and the wait ends before
// the deadline.
func TestNotifyUser_ModalEndsBeforeDeadline(t *testing.T) {
	defer func(s time.Duration) { modalSlack = s }(modalSlack)
	modalSlack = 50 * time.Millisecond
	t.Cleanup(func() { SetUserModal(nil) })
	var asked time.Duration
	SetUserModal(func(ctx context.Context, m DesktopModal) ([]ModalResult, []string) {
		asked = m.Timeout
		<-ctx.Done() // a helper that never answers
		return []ModalResult{{User: "alice", Err: "no answer from the session helper"}}, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	payload := map[string]interface{}{"title": "t", "message": "m", "mode": "modal", "timeout_minutes": float64(30)}
	_, err := Find("notify-user").Run(ctx, nil, taskstore.Task{Payload: payload})
	if ctx.Err() != nil {
		t.Errorf("the task ran into its deadline; the note would be lost")
	}
	if err == nil || !strings.Contains(err.Error(), "nobody acknowledged: alice: not shown") {
		t.Errorf("err = %v", err)
	}
	if asked != time.Second { // the shortest a helper takes
		t.Errorf("dialog timeout = %v, want it cut to the task's deadline", asked)
	}
}
