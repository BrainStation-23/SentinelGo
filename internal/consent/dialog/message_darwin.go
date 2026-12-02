//go:build darwin

package dialog

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// darwinIcons are display dialog's icons per level.
var darwinIcons = map[string]string{LevelInfo: "note", LevelWarning: "caution", LevelError: "stop"}

// messageScript is the AppleScript for a message with n buttons (1 or 2)
// and the given icon, giving up after SG_GIVEUP seconds when giveUp is set.
// All text, the button labels included, comes from the environment, never
// inside the script: the script is built from fixed parts only. The first
// button is the default and sits on the right.
func messageScript(n int, icon string, giveUp bool) string {
	buttons := "{b1}"
	if n == 2 {
		buttons = "{b2, b1}"
	}
	var b strings.Builder
	b.WriteString("set t to system attribute \"SG_TITLE\"\n")
	b.WriteString("set m to system attribute \"SG_MSG\"\n")
	b.WriteString("set b1 to system attribute \"SG_B1\"\n")
	if n == 2 {
		b.WriteString("set b2 to system attribute \"SG_B2\"\n")
	}
	fmt.Fprintf(&b, "set r to display dialog m with title t buttons %s default button b1 with icon %s", buttons, icon)
	if giveUp {
		b.WriteString(" giving up after ((system attribute \"SG_GIVEUP\") as integer)")
		b.WriteString("\nif gave up of r then return (character id 1) & \"gave up\"")
	}
	b.WriteString("\nreturn button returned of r")
	return b.String()
}

// gaveUp is what messageScript prints when the dialog gave up: a control
// character no button label can hold (MsgButtons).
const gaveUp = "\x01gave up"

// showMessage shows m with display dialog and returns the button's label,
// ErrNoAnswer when the dialog gave up or ctx ended it, and "" when it was
// closed some other way (no window server).
func showMessage(ctx context.Context, m Msg) (string, error) {
	env := []string{"SG_TITLE=" + m.Title, "SG_MSG=" + m.Body, "SG_B1=" + m.Buttons[0]}
	if len(m.Buttons) == 2 {
		env = append(env, "SG_B2="+m.Buttons[1])
	}
	giveUpAfter := m.Timeout > 0
	if giveUpAfter {
		env = append(env, "SG_GIVEUP="+strconv.Itoa(max(1, int(m.Timeout.Seconds()))))
	}
	out, err := runOsascript(ctx, messageScript(len(m.Buttons), darwinIcons[m.Level], giveUpAfter), env)
	if ctx.Err() != nil {
		return "", ErrNoAnswer
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	out = strings.TrimSpace(out)
	if out == gaveUp {
		return "", ErrNoAnswer
	}
	return out, nil
}
