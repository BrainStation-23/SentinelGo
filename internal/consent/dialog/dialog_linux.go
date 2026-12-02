//go:build linux

package dialog

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
)

// Dialog tools, from fixed paths (never PATH), like the DLP override prompt.
var (
	zenityPaths  = []string{"/usr/bin/zenity", "/bin/zenity"}
	kdialogPaths = []string{"/usr/bin/kdialog", "/bin/kdialog"}
)

// findTool returns the first of paths that exists.
func findTool(paths []string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// available: zenity or kdialog is installed (#587, option A). A device
// without either stays on portal approval.
func available() bool {
	return findTool(zenityPaths) != "" || findTool(kdialogPaths) != ""
}

// Button labels. "Not now" and closing the window are a dismiss: asked again
// later. Neither tool can tell a closed window from its cancel button, so
// Deny is a button of its own and never the cancel one.
const (
	labelAllow  = "Allow"
	labelDeny   = "Deny"
	labelView   = "View script"
	labelNotNow = "Not now"
)

// maxViews bounds how often View script can reopen the dialog.
const maxViews = 20

// runTool runs a dialog tool and returns its output and exit code; err only
// when it couldn't run at all. A var so tests can fake the tools.
var runTool = func(ctx context.Context, bin string, args ...string) (string, int, error) {
	out, err := exec.CommandContext(ctx, bin, args...).Output() // #nosec G204 -- fixed tool path; text as plain arguments, no shell
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode(), nil
	}
	return string(out), 0, err
}

// linuxTool is one tool's question, viewer and answer.
type linuxTool struct {
	question func(a Ask) []string
	viewer   func(title, file string) []string
	answer   func(code int, out string) string // a choice, or labelView
}

var (
	zenityTool = linuxTool{
		// --no-markup: the request's text is shown as written, never as Pango
		// markup. --default-cancel: Return answers Not now.
		question: func(a Ask) []string {
			return []string{"--question", "--no-markup", "--default-cancel", "--width=520", "--title=" + a.Title, "--text=" + a.Message,
				"--ok-label=" + labelAllow, "--cancel-label=" + labelNotNow, "--extra-button=" + labelDeny, "--extra-button=" + labelView}
		},
		viewer: func(title, file string) []string {
			return []string{"--text-info", "--width=820", "--height=560", "--title=" + title, "--filename=" + file}
		},
		answer: func(code int, out string) string {
			if code == 0 {
				return ChoiceAllow
			}
			switch strings.TrimSpace(out) { // an extra button prints its label and exits 1
			case labelDeny:
				return ChoiceDeny
			case labelView:
				return labelView
			}
			return ChoiceDismiss
		},
	}
	kdialogTool = linuxTool{
		// A menu: OK on an item prints its tag; Cancel or closing exits 1.
		question: func(a Ask) []string {
			return []string{"--title", a.Title, "--menu", a.Message,
				ChoiceAllow, labelAllow, ChoiceDeny, labelDeny, "view", labelView}
		},
		viewer: func(title, file string) []string {
			return []string{"--title", title, "--textbox", file, "820", "560"}
		},
		answer: func(code int, out string) string {
			if code != 0 {
				return ChoiceDismiss
			}
			switch strings.TrimSpace(out) {
			case ChoiceAllow:
				return ChoiceAllow
			case ChoiceDeny:
				return ChoiceDeny
			case "view":
				return labelView
			}
			return ChoiceDismiss
		},
	}
)

// Show asks the owner with zenity (GNOME and most desktops) or kdialog
// (KDE) in the helper's (the user's) session and returns ChoiceAllow,
// ChoiceDeny or ChoiceDismiss. Without either, it returns ErrUnavailable and
// the request stays pending.
func Show(ctx context.Context, a Ask) (string, error) {
	bin, tool := findTool(zenityPaths), zenityTool
	if bin == "" {
		bin, tool = findTool(kdialogPaths), kdialogTool
	}
	if bin == "" {
		return "", ErrUnavailable
	}
	for range maxViews {
		out, code, err := runTool(ctx, bin, tool.question(a)...)
		if ctx.Err() != nil {
			return ChoiceDismiss, nil // timed out: asked again later
		}
		if err != nil {
			return "", err
		}
		choice := tool.answer(code, out)
		if choice != labelView {
			return choice, nil
		}
		if err := view(ctx, bin, tool, a); err != nil {
			return "", err
		}
	}
	return ChoiceDismiss, nil
}

// view shows the script and its variables read-only. The text goes to a 0600
// file in the user's temp folder, deleted after.
func view(ctx context.Context, bin string, tool linuxTool, a Ask) error {
	f, err := os.CreateTemp("", "sentinelgo-consent-*.txt")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.WriteString(a.Script + "\n\n--- Variables ---\n" + a.Variables); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, _, err = runTool(ctx, bin, tool.viewer(a.Title+" - script", f.Name())...)
	return err
}
