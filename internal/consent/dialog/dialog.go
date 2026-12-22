// Package dialog shows native dialogs in the signed-in user's session: the
// command consent dialog (#581, Show) and an admin's message that waits for
// the user's acknowledgment (#600, ShowMessage). It runs in the session
// helper, as the user. The service decides what to ask and records the
// answer; this package only shows the dialog and returns the user's choice.
//
// Windows: the native Task Dialog, in-process (#595); View the script opens
// a read-only viewer in Windows PowerShell, which gets the text through
// environment variables and the script through stdin, never inside the
// PowerShell script itself. macOS: osascript, with the text in environment
// variables. Linux: zenity or kdialog, with the text as plain arguments.
package dialog

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Ask is what the dialog shows.
type Ask struct {
	Title   string
	Message string
	// Script and Variables are shown read-only behind "View script".
	Script    string
	Variables string
	// Details are the request's parts, for a dialog that lays them out
	// itself (Windows). nil, from a service that predates them, shows
	// Title and Message.
	Details *Details
}

// Details is a request as the Windows dialog lays it out. All text is the
// server's, so the dialog treats it as plain text.
type Details struct {
	Command     string `json:"command"`
	Description string `json:"description,omitempty"`
	// Console is the host of the console the agent is enrolled with: who
	// is asking.
	Console string `json:"console,omitempty"`
	// Phase is "approve" (IT asks) or "confirm" (the owner asked, an admin
	// approved).
	Phase            string `json:"phase,omitempty"`
	RequestedBy      string `json:"requested_by,omitempty"`
	RequestedByEmail string `json:"requested_by_email,omitempty"`
	ApprovedBy       string `json:"approved_by,omitempty"`
	Reason           string `json:"reason,omitempty"`
	// RequestedAt and ExpiresAt are display text in the device's time zone.
	RequestedAt  string `json:"requested_at,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	GraceMinutes int    `json:"grace_minutes,omitempty"`
	// ScriptName and ScriptSHA256 describe Ask.Script; empty for a native
	// command, which has no script.
	ScriptName   string `json:"script_name,omitempty"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
}

// Choices, the same words as ipc.ConsentAllow / ConsentDeny / ConsentDismiss.
const (
	ChoiceAllow   = "allow"
	ChoiceDeny    = "deny"
	ChoiceDismiss = "dismiss"
)

// Available reports whether this device can show the dialogs: always on
// Windows and macOS, and on Linux when zenity or kdialog is installed (#587,
// option A). The agent advertises command_consent_v1 (and enforces local
// consent) and desktop_modal_v1 only where it is true.
func Available() bool { return available() }

// ErrUnavailable means no dialog can be shown in this session.
var ErrUnavailable = errors.New("no dialog available in this session")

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

// Msg is an admin's message shown as a modal dialog that waits for the user
// (#600). All text is the server's and is shown as plain text.
type Msg struct {
	Title string
	Body  string
	Level string // LevelInfo, LevelWarning or LevelError; anything else is info
	// Buttons are the labels, 1 or 2; the first is the default button.
	// Empty means one OK button.
	Buttons []string
	// Timeout closes the dialog unanswered; 0 means it stays until ctx ends.
	Timeout time.Duration
}

// Message levels: the dialog's icon.
const (
	LevelInfo    = "info"
	LevelWarning = "warning"
	LevelError   = "error"
)

// ErrNoAnswer is ShowMessage's result when the timeout (or ctx) closed the
// dialog before the user clicked a button.
var ErrNoAnswer = errors.New("no answer")

// Button limits: at most maxButtons, each cut to maxButtonLabel runes.
const (
	maxButtons     = 2
	maxButtonLabel = 32
	defaultButton  = "OK"
)

// MsgButtons is the buttons a dialog for labels shows: trimmed, on one line,
// empty and repeated ones dropped, at most 2, each at most 32 runes, and OK
// when none is left. Distinct labels let the answer name one button.
func MsgButtons(labels []string) []string {
	var out []string
	for _, b := range labels {
		b = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, strings.ToValidUTF8(b, "")))
		if utf8.RuneCountInString(b) > maxButtonLabel {
			b = strings.TrimSpace(string([]rune(b)[:maxButtonLabel]))
		}
		if b == "" || slices.Contains(out, b) {
			continue
		}
		out = append(out, b)
		if len(out) == maxButtons {
			break
		}
	}
	if len(out) == 0 {
		out = []string{defaultButton}
	}
	return out
}

// msgLevel is a level the dialogs know, info when unknown.
func msgLevel(level string) string {
	switch level {
	case LevelWarning, LevelError:
		return level
	}
	return LevelInfo
}

// ShowMessage shows m as a modal dialog in front of the helper's (the
// user's) session and waits for a button. It returns the clicked button's
// label; "" with a nil error when the user closed the dialog without one
// (where the OS can tell them apart); ErrNoAnswer when m.Timeout or ctx
// closed it first. The text is never logged.
func ShowMessage(ctx context.Context, m Msg) (string, error) {
	m.Buttons, m.Level = MsgButtons(m.Buttons), msgLevel(m.Level)
	m.Title, m.Body = clip(m.Title), clip(m.Body)
	if m.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, m.Timeout)
		defer cancel()
	}
	choice, err := showMessage(ctx, m)
	if err != nil {
		return "", err
	}
	if !slices.Contains(m.Buttons, choice) {
		choice = "" // closed, or output that names no button
	}
	if choice == "" && ctx.Err() != nil {
		return "", ErrNoAnswer
	}
	return choice, nil
}

// Confirmation is a question the agent itself asks, with two buttons:
// Decline, the default (so Return never accepts), and Accept. Unlike Msg it
// isn't an admin's message: the agent writes the text (the first-connect
// question before a self-service enrollment, #631), so every build has it,
// the read-only build too, which leaves out ShowMessage (#547).
type Confirmation struct {
	Title, Body     string
	Decline, Accept string
}

// confirmShow is showMessage; a var so tests can answer Confirm.
var confirmShow = showMessage

// Confirm shows c as a warning dialog in the helper's (the user's) session
// and waits until the user clicks a button or ctx ends. It returns the
// clicked label: c.Accept or c.Decline; "" with a nil error when the user
// closed the dialog without one; ErrNoAnswer when ctx closed it first. The
// text is never logged.
func Confirm(ctx context.Context, c Confirmation) (string, error) {
	buttons := MsgButtons([]string{c.Decline, c.Accept})
	choice, err := confirmShow(ctx, Msg{Title: clip(c.Title), Body: clip(c.Body), Level: LevelWarning, Buttons: buttons})
	if err != nil {
		return "", err
	}
	if !slices.Contains(buttons, choice) {
		choice = ""
	}
	if choice == "" && ctx.Err() != nil {
		return "", ErrNoAnswer
	}
	return choice, nil
}
