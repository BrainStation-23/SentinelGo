package native

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// notify-user modes (#600). A payload without a mode is a notification, so
// a console that predates modal mode keeps working.
const (
	NotifyModeNotification = "notification"
	NotifyModeModal        = "modal"
)

// Modal limits. The message may be longer than a toast's: a dialog shows it
// all.
const (
	maxModalMessage     = 1024
	maxModalButtons     = 2
	maxModalButtonLabel = 32
	defaultModalTimeout = 30  // minutes
	maxModalTimeout     = 240 // minutes
)

// modalSlack is the room left before the task's deadline: the helpers close
// their dialogs, answer, and the task reports its note before the executor
// gives up on it. The executor's deadline comes from the same
// timeout_minutes, so without it a modal nobody answers would end as a
// task timeout instead of with its note.
var modalSlack = 15 * time.Second

// Outcomes in a ModalResult, the same words as ipc.MessageAnswered,
// MessageClosed and MessageTimeout.
const (
	ModalAnswered = "answered"
	ModalClosed   = "closed"
	ModalTimeout  = "timeout"
)

// DesktopModal is an admin's message shown as a modal dialog that waits for
// the user (#600).
type DesktopModal struct {
	DesktopNotification
	// Buttons are 1 or 2 labels; the first is the default.
	Buttons []string
	// Timeout is how long each dialog stays open unanswered.
	Timeout time.Duration
}

// ModalResult is one session's answer. Outcome is ModalAnswered (with
// Choice and AnsweredAt), ModalClosed or ModalTimeout; Err is set instead
// when the dialog couldn't be shown or the helper didn't answer.
type ModalResult struct {
	User       string
	Outcome    string
	Choice     string
	AnsweredAt time.Time
	Err        string
}

// UserModal shows m in every session with a connected helper and waits for
// each user until ctx ends; it returns each session's result and the
// signed-in users without a connected helper, like UserNotifier. The service
// installs it.
type UserModal func(ctx context.Context, m DesktopModal) (results []ModalResult, unreached []string)

var (
	userModalMu sync.RWMutex
	userModal   UserModal
)

// SetUserModal installs (or with nil removes) the hook notify-user's modal
// mode calls.
func SetUserModal(f UserModal) {
	userModalMu.Lock()
	defer userModalMu.Unlock()
	userModal = f
}

// modalZone is the time zone of the answer times in the note: the device's.
// A var so tests can pin it.
var modalZone = time.Local

// parseNotifyMode reads payload.mode: missing, null or "" is a
// notification; anything but the two modes is refused rather than shown
// some other way.
func parseNotifyMode(p map[string]interface{}) (string, error) {
	v, ok := p["mode"]
	if !ok || v == nil {
		return NotifyModeNotification, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", errors.New("notify-user: payload.mode must be a string")
	}
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "", NotifyModeNotification:
		return NotifyModeNotification, nil
	case NotifyModeModal:
		return NotifyModeModal, nil
	}
	return "", fmt.Errorf("notify-user: payload.mode %q is not %q or %q", s, NotifyModeNotification, NotifyModeModal)
}

// parseModal validates a modal payload: the notification's title, message
// (up to maxModalMessage runes) and level, plus buttons and timeout_minutes.
func parseModal(p map[string]interface{}) (DesktopModal, error) {
	n, err := parseText(p, maxModalMessage)
	if err != nil {
		return DesktopModal{}, err
	}
	buttons, err := parseButtons(p)
	if err != nil {
		return DesktopModal{}, err
	}
	timeout, err := parseModalTimeout(p)
	if err != nil {
		return DesktopModal{}, err
	}
	return DesktopModal{DesktopNotification: n, Buttons: buttons, Timeout: timeout}, nil
}

// parseButtons reads payload.buttons: 1 or 2 distinct, non-empty labels, each
// cut to maxModalButtonLabel runes; missing, null or [] is one OK button.
func parseButtons(p map[string]interface{}) ([]string, error) {
	v, ok := p["buttons"]
	if !ok || v == nil {
		return []string{"OK"}, nil
	}
	list, ok := v.([]interface{})
	if !ok {
		return nil, errors.New("notify-user: payload.buttons must be a list of labels")
	}
	if len(list) == 0 {
		return []string{"OK"}, nil
	}
	if len(list) > maxModalButtons {
		return nil, fmt.Errorf("notify-user: payload.buttons has %d labels, at most %d", len(list), maxModalButtons)
	}
	out := make([]string, 0, len(list))
	for i, b := range list {
		s, err := buttonLabel(i, b)
		if err != nil {
			return nil, err
		}
		if slices.Contains(out, s) {
			return nil, fmt.Errorf("notify-user: payload.buttons repeats %q", s)
		}
		out = append(out, s)
	}
	return out, nil
}

// buttonLabel reads payload.buttons[i]: a non-empty string, put on one line
// and cut to maxModalButtonLabel runes.
func buttonLabel(i int, v interface{}) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("notify-user: payload.buttons[%d] must be a string", i)
	}
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	if s == "" {
		return "", fmt.Errorf("notify-user: payload.buttons[%d] is empty", i)
	}
	if utf8.RuneCountInString(s) > maxModalButtonLabel {
		s = strings.TrimSpace(string([]rune(s)[:maxModalButtonLabel]))
	}
	return s, nil
}

// parseModalTimeout reads payload.timeout_minutes: a number from 1 to
// maxModalTimeout; missing or null is defaultModalTimeout.
func parseModalTimeout(p map[string]interface{}) (time.Duration, error) {
	v, ok := p["timeout_minutes"]
	if !ok || v == nil {
		return defaultModalTimeout * time.Minute, nil
	}
	var mins float64
	switch n := v.(type) {
	case float64:
		mins = n
	case int:
		mins = float64(n)
	default:
		return 0, errors.New("notify-user: payload.timeout_minutes must be a number")
	}
	if math.IsNaN(mins) || mins < 1 || mins > maxModalTimeout {
		return 0, fmt.Errorf("notify-user: payload.timeout_minutes must be from 1 to %d", maxModalTimeout)
	}
	return time.Duration(mins * float64(time.Minute)), nil
}

// runModal shows a modal to every signed-in user and waits for their
// answers, up to the payload's timeout but always ending before the task's
// deadline.
func runModal(ctx context.Context, p map[string]interface{}) (string, error) {
	m, err := parseModal(p)
	if err != nil {
		return "", err
	}
	userModalMu.RLock()
	f := userModal
	userModalMu.RUnlock()
	if f == nil {
		return "", errors.New("modal messages are unavailable: the session helper service isn't running")
	}
	asked := m.Timeout
	// Wait for the answers for the timeout plus the helpers' time to answer,
	// but stop modalSlack before the task's deadline. The dialogs close
	// modalSlack before the wait ends (at least a second: the helpers take
	// whole seconds).
	wait := m.Timeout + modalSlack
	if dl, ok := ctx.Deadline(); ok {
		wait = min(wait, max(time.Until(dl)-modalSlack, 0))
		m.Timeout = min(m.Timeout, max(wait-modalSlack, time.Second))
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	results, unreached := f(ctx, m)
	return modalNote(results, unreached, asked)
}

// modalNote turns the sessions' answers into the task's note, one entry per
// session ("alice: acknowledged (OK) at 14:32", "bob: no answer in 30 min",
// "carol: closed"): success when at least one user clicked a button.
func modalNote(results []ModalResult, unreached []string, timeout time.Duration) (string, error) {
	parts := make([]string, 0, len(results)+1)
	answered := 0
	for _, r := range results {
		switch {
		case r.Err != "":
			parts = append(parts, r.User+": not shown: "+r.Err)
		case r.Outcome == ModalAnswered:
			answered++
			parts = append(parts, fmt.Sprintf("%s: acknowledged (%s) at %s", r.User, r.Choice, r.AnsweredAt.In(modalZone).Format("15:04")))
		case r.Outcome == ModalClosed:
			parts = append(parts, r.User+": closed")
		default:
			parts = append(parts, fmt.Sprintf("%s: no answer in %d min", r.User, int(timeout.Round(time.Minute)/time.Minute)))
		}
	}
	parts = append(parts, notConnected(unreached)...)
	if answered == 0 {
		if len(parts) == 0 {
			return "", errNoUser
		}
		return "", fmt.Errorf("nobody acknowledged: %s", strings.Join(parts, "; "))
	}
	return strings.Join(parts, "; "), nil
}
