//go:build linux

package dialog

import (
	"context"
	"strconv"
	"strings"
)

// zenityExitTimeout is zenity's exit code when --timeout closed it.
const zenityExitTimeout = 5

// messageTool is one tool's message dialog: its arguments and how its exit
// code and output name a button ("" for none).
type messageTool struct {
	args   func(m Msg) []string
	answer func(m Msg, code int, out string) string
}

var (
	zenityMessage = messageTool{
		// The level's dialog with the first button as OK and the second as
		// an extra button, which prints its label and exits 1. Closing exits
		// 1 with no output, --timeout exits 5. --no-markup: the text is
		// shown as written, never as Pango markup.
		args: func(m Msg) []string {
			kind := map[string]string{LevelInfo: "--info", LevelWarning: "--warning", LevelError: "--error"}[m.Level]
			a := []string{kind, "--no-markup", "--width=420", "--title=" + m.Title, "--text=" + m.Body, "--ok-label=" + m.Buttons[0]}
			if len(m.Buttons) == 2 {
				a = append(a, "--extra-button="+m.Buttons[1])
			}
			if m.Timeout > 0 {
				a = append(a, "--timeout="+strconv.Itoa(max(1, int(m.Timeout.Seconds()))))
			}
			return a
		},
		answer: func(m Msg, code int, out string) string {
			switch {
			case code == 0:
				return m.Buttons[0]
			case code == 1 && len(m.Buttons) == 2 && strings.TrimSpace(out) == m.Buttons[1]:
				return m.Buttons[1]
			}
			return "" // closed, or timed out
		},
	}
	kdialogMessage = messageTool{
		// One button: a message box, whose window close also answers OK.
		// Two: yes/no with the labels, where closing the window answers the
		// second button. kdialog has no timeout; the context ends it.
		args: func(m Msg) []string {
			if len(m.Buttons) == 1 {
				kind := map[string]string{LevelInfo: "--msgbox", LevelWarning: "--sorry", LevelError: "--error"}[m.Level]
				return []string{"--title", m.Title, kind, m.Body, "--ok-label", m.Buttons[0]}
			}
			kind := "--warningyesno"
			if m.Level == LevelInfo {
				kind = "--yesno"
			}
			return []string{"--title", m.Title, kind, m.Body, "--yes-label", m.Buttons[0], "--no-label", m.Buttons[1]}
		},
		answer: func(m Msg, code int, _ string) string {
			switch {
			case code == 0:
				return m.Buttons[0]
			case code == 1 && len(m.Buttons) == 2:
				return m.Buttons[1]
			}
			return ""
		},
	}
)

// showMessage shows m with zenity or kdialog and returns the button's label,
// "" when none was clicked, ErrNoAnswer when it timed out. Without either
// tool it returns ErrUnavailable.
func showMessage(ctx context.Context, m Msg) (string, error) {
	bin, tool := findTool(zenityPaths), zenityMessage
	if bin == "" {
		bin, tool = findTool(kdialogPaths), kdialogMessage
	}
	if bin == "" {
		return "", ErrUnavailable
	}
	out, code, err := runTool(ctx, bin, tool.args(m)...)
	if ctx.Err() != nil {
		return "", ErrNoAnswer // timed out: the tool was ended
	}
	if err != nil {
		return "", err
	}
	if code == zenityExitTimeout && isZenity(bin) {
		return "", ErrNoAnswer // --timeout closed it
	}
	return tool.answer(m, code, out), nil
}

func isZenity(bin string) bool { return strings.HasSuffix(bin, "/zenity") }
