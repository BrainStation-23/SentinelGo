//go:build darwin

package dialog

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
)

// available: macOS always has the dialog (osascript, #586).
func available() bool { return true }

// darwinScript asks with View script, Deny and Allow and prints the button.
// The title and message come from the environment, never inside the script.
// Deny is the default button, so Return never allows a command by accident.
const darwinScript = `set t to system attribute "SG_TITLE"
set m to system attribute "SG_MSG"
set r to display dialog m with title t buttons {"View script", "Deny", "Allow"} default button "Deny" with icon caution
return button returned of r`

// maxViews bounds how often View script can reopen the dialog.
const maxViews = 20

// Seams for tests: osascript, the consent dialog and the read-only viewer.
var (
	// runOsascript runs an AppleScript built from fixed parts; every text
	// it shows arrives through env, never inside the script.
	runOsascript = func(ctx context.Context, script string, env []string) (string, error) {
		cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script) // #nosec G204 -- fixed script; text arrives via environment
		cmd.Env = append(cmd.Environ(), env...)
		out, err := cmd.Output()
		return string(out), err
	}
	runDialog = func(ctx context.Context, title, message string) (string, error) {
		return runOsascript(ctx, darwinScript, []string{"SG_TITLE=" + clip(title), "SG_MSG=" + clip(message)})
	}
	runViewer = viewReadOnly
)

// Show asks the owner with an AppleScript dialog in the helper's (the
// user's) session and returns ChoiceAllow, ChoiceDeny or ChoiceDismiss.
// View script shows the full script and variables, then asks again.
func Show(ctx context.Context, a Ask) (string, error) {
	for range maxViews {
		out, err := runDialog(ctx, a.Title, a.Message)
		if ctx.Err() != nil {
			return ChoiceDismiss, nil // timed out: asked again later
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ChoiceDismiss, nil // closed, or no window server: asked again later
		}
		if err != nil {
			return "", err
		}
		switch strings.TrimSpace(out) {
		case "Allow":
			return ChoiceAllow, nil
		case "Deny":
			return ChoiceDeny, nil
		case "View script":
			if err := runViewer(ctx, scriptText(a)); err != nil {
				return "", err
			}
		default:
			return ChoiceDismiss, nil
		}
	}
	return ChoiceDismiss, nil
}

// viewReadOnly shows text in Quick Look and waits until it's closed. The
// text goes to a 0600 file in the user's own temp folder, deleted after.
func viewReadOnly(ctx context.Context, text string) error {
	f, err := os.CreateTemp("", "sentinelgo-consent-*.txt")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// qlmanage -p runs until the preview window is closed. Its log output
	// is noise; its exit status says nothing about the user.
	_ = exec.CommandContext(ctx, "/usr/bin/qlmanage", "-p", f.Name()).Run() // #nosec G204 -- fixed tool; our own temp file
	return nil
}

// scriptText is what View script shows: the script, then its variables.
func scriptText(a Ask) string {
	return a.Script + "\n\n--- Variables ---\n" + a.Variables
}
