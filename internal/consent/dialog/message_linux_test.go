//go:build linux

package dialog

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var testMsg = Msg{Title: "Restart", Body: "Save <b>now</b>", Level: LevelWarning, Buttons: []string{"Save now", "Later"}, Timeout: 90 * time.Second}

func TestShowMessage_Zenity(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		code    int
		want    string
		wantErr error
	}{
		{"first button", "", 0, "Save now", nil},
		{"second button", "Later\n", 1, "Later", nil},
		{"closed", "", 1, "", nil},
		{"timed out", "", zenityExitTimeout, "", ErrNoAnswer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := installFake(t, true, true)
			f.answer(tc.out, tc.code)
			got, err := ShowMessage(context.Background(), testMsg)
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Fatalf("ShowMessage = %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
			for _, want := range []string{"--warning", "--no-markup", "--title=Restart", "--text=Save <b>now</b>",
				"--ok-label=Save now", "--extra-button=Later", "--timeout=90"} {
				if !slices.Contains(f.calls[0], want) {
					t.Errorf("zenity args %q lack %q", f.calls[0], want)
				}
			}
		})
	}
}

// One button, no timeout, and the level's dialog.
func TestShowMessage_ZenityOneButton(t *testing.T) {
	f := installFake(t, true, false)
	f.answer("", 0)
	got, err := ShowMessage(context.Background(), Msg{Title: "t", Body: "b", Level: LevelError})
	if err != nil || got != "OK" {
		t.Fatalf("ShowMessage = %q, %v", got, err)
	}
	args := f.calls[0]
	if args[0] != "--error" || !slices.Contains(args, "--ok-label=OK") {
		t.Errorf("zenity args = %q", args)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--extra-button=") || strings.HasPrefix(a, "--timeout=") {
			t.Errorf("zenity args = %q, want no %s", args, a)
		}
	}
}

func TestShowMessage_Kdialog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		msg     Msg
		code    int
		want    string
		argKind string
	}{
		{"yes", testMsg, 0, "Save now", "--warningyesno"},
		{"no", testMsg, 1, "Later", "--warningyesno"},
		{"info two buttons", Msg{Title: "t", Body: "b", Buttons: []string{"A", "B"}}, 0, "A", "--yesno"},
		{"message box", Msg{Title: "t", Body: "b", Level: LevelWarning}, 0, "OK", "--sorry"},
		{"message box failed", Msg{Title: "t", Body: "b"}, 254, "", "--msgbox"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := installFake(t, false, true)
			f.answer("", tc.code)
			got, err := ShowMessage(context.Background(), tc.msg)
			if err != nil || got != tc.want {
				t.Fatalf("ShowMessage = %q, %v; want %q", got, err, tc.want)
			}
			if !slices.Contains(f.calls[0], tc.argKind) {
				t.Errorf("kdialog args = %q, want %s", f.calls[0], tc.argKind)
			}
		})
	}
}

func TestShowMessage_NoTool(t *testing.T) {
	installFake(t, false, false)
	if _, err := ShowMessage(context.Background(), testMsg); !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
}

// The timeout ends a tool that has none of its own (kdialog).
func TestShowMessage_ContextTimeout(t *testing.T) {
	installFake(t, false, true)
	runTool = func(ctx context.Context, _ string, _ ...string) (string, int, error) {
		<-ctx.Done()
		return "", -1, nil
	}
	if _, err := ShowMessage(context.Background(), Msg{Title: "t", Body: "b", Timeout: 20 * time.Millisecond}); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("err = %v, want ErrNoAnswer", err)
	}
}
