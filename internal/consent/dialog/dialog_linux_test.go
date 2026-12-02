//go:build linux

package dialog

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeTools installs fake zenity/kdialog binaries (files only; runTool is
// faked) and answers questions in turn. It records the viewer's file
// contents and every argument list.
type fakeRun struct {
	answers []struct {
		out  string
		code int
	}
	calls  [][]string
	viewed []string
}

func installFake(t *testing.T, zenity, kdialog bool) *fakeRun {
	t.Helper()
	dir := t.TempDir()
	oldZ, oldK, oldRun := zenityPaths, kdialogPaths, runTool
	t.Cleanup(func() { zenityPaths, kdialogPaths, runTool = oldZ, oldK, oldRun })
	mk := func(name string, on bool) []string {
		p := filepath.Join(dir, name)
		if on {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return []string{p}
	}
	zenityPaths, kdialogPaths = mk("zenity", zenity), mk("kdialog", kdialog)
	f := &fakeRun{}
	runTool = func(_ context.Context, _ string, args ...string) (string, int, error) {
		f.calls = append(f.calls, args)
		for i, a := range args {
			file := ""
			switch {
			case strings.HasPrefix(a, "--filename="):
				file = strings.TrimPrefix(a, "--filename=")
			case a == "--textbox" && i+1 < len(args):
				file = args[i+1]
			}
			if file != "" {
				b, _ := os.ReadFile(file) // #nosec G304 -- test temp file
				f.viewed = append(f.viewed, string(b))
				return "", 0, nil
			}
		}
		if len(f.answers) == 0 {
			return "", 1, nil
		}
		a := f.answers[0]
		f.answers = f.answers[1:]
		return a.out, a.code, nil
	}
	return f
}

func (f *fakeRun) answer(out string, code int) *fakeRun {
	f.answers = append(f.answers, struct {
		out  string
		code int
	}{out, code})
	return f
}

var testAsk = Ask{Title: "IT request", Message: "Rahim asks <b>x</b>", Script: "echo hi", Variables: `{"a": 1}`}

func TestShow_Zenity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*fakeRun)
		want  string
		views int
	}{
		{"allow", func(f *fakeRun) { f.answer("", 0) }, ChoiceAllow, 0},
		{"deny", func(f *fakeRun) { f.answer("Deny\n", 1) }, ChoiceDeny, 0},
		{"not now or closed", func(f *fakeRun) { f.answer("", 1) }, ChoiceDismiss, 0},
		{"view then deny", func(f *fakeRun) { f.answer("View script\n", 1).answer("Deny\n", 1) }, ChoiceDeny, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := installFake(t, true, true)
			tc.setup(f)
			got, err := Show(context.Background(), testAsk)
			if err != nil || got != tc.want {
				t.Fatalf("Show = %q, %v; want %q", got, err, tc.want)
			}
			if len(f.viewed) != tc.views {
				t.Fatalf("viewed %d, want %d", len(f.viewed), tc.views)
			}
			for _, v := range f.viewed {
				if !strings.Contains(v, "echo hi") || !strings.Contains(v, `{"a": 1}`) {
					t.Errorf("viewer showed %q", v)
				}
			}
			q := f.calls[0]
			for _, want := range []string{"--question", "--no-markup", "--default-cancel", "--text=Rahim asks <b>x</b>", "--ok-label=Allow", "--extra-button=Deny"} {
				if !slices.Contains(q, want) {
					t.Errorf("zenity args %q lack %q", q, want)
				}
			}
		})
	}
}

func TestShow_Kdialog(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*fakeRun)
		want  string
	}{
		{"allow", func(f *fakeRun) { f.answer("allow\n", 0) }, ChoiceAllow},
		{"deny", func(f *fakeRun) { f.answer("deny\n", 0) }, ChoiceDeny},
		{"cancel or closed", func(f *fakeRun) { f.answer("", 1) }, ChoiceDismiss},
		{"view then allow", func(f *fakeRun) { f.answer("view\n", 0).answer("allow\n", 0) }, ChoiceAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := installFake(t, false, true)
			tc.setup(f)
			if got, err := Show(context.Background(), testAsk); err != nil || got != tc.want {
				t.Fatalf("Show = %q, %v; want %q", got, err, tc.want)
			}
			if !slices.Contains(f.calls[0], "--menu") {
				t.Errorf("kdialog args = %q, want a menu", f.calls[0])
			}
		})
	}
}

func TestShow_NoTool(t *testing.T) {
	installFake(t, false, false)
	if available() {
		t.Error("available() with no tool installed")
	}
	if _, err := Show(context.Background(), testAsk); err != ErrUnavailable {
		t.Errorf("Show with no tool: err = %v, want ErrUnavailable", err)
	}
}

func TestShow_ViewLimit(t *testing.T) {
	f := installFake(t, true, false)
	for range maxViews + 1 {
		f.answer("View script\n", 1)
	}
	if got, err := Show(context.Background(), testAsk); err != nil || got != ChoiceDismiss {
		t.Errorf("Show = %q, %v; want dismiss", got, err)
	}
}
