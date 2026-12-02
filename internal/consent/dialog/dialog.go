// Package dialog shows the command consent dialog in the device owner's
// session (#581). It runs in the session helper, as the user. The service
// decides what to ask and records the answer; this package only shows the
// request and returns the owner's choice.
//
// Windows: a WinForms dialog through Windows PowerShell, like the DLP
// override prompt. Text reaches it through environment variables and the
// script through stdin, never inside the PowerShell script itself.
package dialog

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Ask is what the dialog shows.
type Ask struct {
	Title   string
	Message string
	// Script and Variables are shown read-only behind "View script".
	Script    string
	Variables string
}

// Choices, the same words as ipc.ConsentAllow / ConsentDeny / ConsentDismiss.
const (
	ChoiceAllow   = "allow"
	ChoiceDeny    = "deny"
	ChoiceDismiss = "dismiss"
)

// Available reports whether this device can show the dialog: always on
// Windows and macOS, and on Linux when zenity or kdialog is installed (#587,
// option A). The agent advertises command_consent_v1 and enforces local
// consent only where it is true.
func Available() bool { return available() }

// ErrUnavailable means no dialog can be shown in this session.
var ErrUnavailable = errors.New("no consent dialog available in this session")

// maxEnvText caps the text passed through one environment variable; Windows
// allows 32767 characters per variable.
const maxEnvText = 16 << 10

// clip cuts s to at most maxEnvText bytes on a rune boundary, saying so.
func clip(s string) string {
	if len(s) <= maxEnvText {
		return s
	}
	cut := maxEnvText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n… (cut here; the full text is in the console)"
}

// parseChoice reads the dialog's output; anything but allow or deny is a
// dismiss, so the service asks again later.
func parseChoice(out string) string {
	switch c := strings.TrimSpace(out); c {
	case ChoiceAllow, ChoiceDeny:
		return c
	}
	return ChoiceDismiss
}
