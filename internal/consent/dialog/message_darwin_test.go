//go:build darwin

package dialog

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeOsascript answers with out and err and records the script and env.
func fakeOsascript(t *testing.T, out string, err error) (script *string, env *[]string) {
	t.Helper()
	old := runOsascript
	t.Cleanup(func() { runOsascript = old })
	var s string
	var e []string
	runOsascript = func(_ context.Context, sc string, en []string) (string, error) {
		s, e = sc, en
		return out, err
	}
	return &s, &e
}

func TestShowMessage_Darwin(t *testing.T) {
	msg := Msg{Title: "Restart", Body: `Save "now"`, Level: LevelError, Buttons: []string{"Save now", "Later"}, Timeout: 90 * time.Second}
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		want    string
		wantErr error
	}{
		{"first", "Save now\n", nil, "Save now", nil},
		{"second", "Later\n", nil, "Later", nil},
		{"gave up", gaveUp + "\n", nil, "", ErrNoAnswer},
		{"no window server", "", &exec.ExitError{}, "", nil},
		{"not a button", "Other\n", nil, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script, env := fakeOsascript(t, tc.out, tc.err)
			got, err := ShowMessage(context.Background(), msg)
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Fatalf("ShowMessage = %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
			for _, want := range []string{"SG_TITLE=Restart", `SG_MSG=Save "now"`, "SG_B1=Save now", "SG_B2=Later", "SG_GIVEUP=90"} {
				if !slices.Contains(*env, want) {
					t.Errorf("env %q lacks %q", *env, want)
				}
			}
			// The text is never inside the script.
			if strings.Contains(*script, "Save") || strings.Contains(*script, "Later") {
				t.Errorf("script holds message text:\n%s", *script)
			}
			for _, want := range []string{"buttons {b2, b1} default button b1", "with icon stop", "giving up after"} {
				if !strings.Contains(*script, want) {
					t.Errorf("script lacks %q:\n%s", want, *script)
				}
			}
		})
	}
}

func TestMessageScript_OneButtonNoTimeout(t *testing.T) {
	s := messageScript(1, "note", false)
	if !strings.Contains(s, "buttons {b1} default button b1 with icon note") || strings.Contains(s, "giving up") || strings.Contains(s, "SG_B2") {
		t.Errorf("script:\n%s", s)
	}
}
