//go:build darwin

package dialog

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// fakeDialog answers with the given buttons in turn and records what View
// script showed.
func fakeDialog(t *testing.T, answers ...string) *[]string {
	t.Helper()
	oldD, oldV := runDialog, runViewer
	t.Cleanup(func() { runDialog, runViewer = oldD, oldV })
	var viewed []string
	runDialog = func(_ context.Context, title, message string) (string, error) {
		if title != "T" || message != "M" {
			t.Errorf("dialog got %q / %q", title, message)
		}
		if len(answers) == 0 {
			return "", errors.New("no more answers")
		}
		a := answers[0]
		answers = answers[1:]
		if a == "exit" {
			return "", &exec.ExitError{}
		}
		return a + "\n", nil
	}
	runViewer = func(_ context.Context, text string) error {
		viewed = append(viewed, text)
		return nil
	}
	return &viewed
}

func TestShow_Darwin(t *testing.T) {
	ask := Ask{Title: "T", Message: "M", Script: "echo hi", Variables: `{"a": 1}`}
	for _, tc := range []struct {
		name    string
		answers []string
		want    string
		views   int
	}{
		{"allow", []string{"Allow"}, ChoiceAllow, 0},
		{"deny", []string{"Deny"}, ChoiceDeny, 0},
		{"view then allow", []string{"View script", "View script", "Allow"}, ChoiceAllow, 2},
		{"closed", []string{"exit"}, ChoiceDismiss, 0},
		{"unknown button", []string{"Later"}, ChoiceDismiss, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viewed := fakeDialog(t, tc.answers...)
			got, err := Show(context.Background(), ask)
			if err != nil || got != tc.want {
				t.Fatalf("Show = %q, %v; want %q", got, err, tc.want)
			}
			if len(*viewed) != tc.views {
				t.Fatalf("viewed %d times, want %d", len(*viewed), tc.views)
			}
			for _, v := range *viewed {
				if !strings.Contains(v, "echo hi") || !strings.Contains(v, `{"a": 1}`) {
					t.Errorf("viewer got %q, want the script and variables", v)
				}
			}
		})
	}
}

func TestShow_DarwinViewLimit(t *testing.T) {
	answers := make([]string, maxViews+1)
	for i := range answers {
		answers[i] = "View script"
	}
	fakeDialog(t, answers...)
	if got, err := Show(context.Background(), Ask{Title: "T", Message: "M"}); err != nil || got != ChoiceDismiss {
		t.Errorf("Show = %q, %v; want dismiss after %d views", got, err, maxViews)
	}
}
