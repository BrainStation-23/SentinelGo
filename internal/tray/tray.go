// Package tray is the consent badge (#581): an icon that tells the device's
// owner that command requests wait for them, and opens the consent dialog
// when they click it. It shows in the notification area on Windows, the menu
// bar on macOS and the StatusNotifierItem tray of Linux desktops.
//
// The badge runs in its own process, `sentinelgo consent-tray`, which the
// session helper starts while requests wait and stops when none do
// (Manager). A crash or a hang there costs only the badge, never the helper's
// clipboard DLP or its dialogs. The two talk over the child's standard
// streams: the helper writes one JSON State per line to its stdin, and the
// child writes a line "open" to its stdout for each click. The child exits
// when its stdin closes, so it never outlives the helper.
//
// The badge shows only a count and a tooltip the service wrote. A click asks
// the service to show the dialog again; the service decides whether to.
package tray

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Command is the hidden subcommand that runs the badge.
const Command = "consent-tray"

// MaxTooltip bounds the tooltip, in bytes.
const MaxTooltip = 120

// ErrUnsupported is Run's error where this OS has no tray here.
var ErrUnsupported = errors.New("tray: not supported on this platform")

// State is what the badge shows. Count 0 hides it.
type State struct {
	Count   int    `json:"count"`
	Tooltip string `json:"tooltip,omitempty"`
}

// clean bounds a state from the pipe.
func (s State) clean() State {
	s.Count = min(max(s.Count, 0), 999)
	s.Tooltip = Clip(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s.Tooltip), MaxTooltip)
	return s
}

// Clip cuts s to at most n bytes without splitting a character.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// openLine is what the child writes for a click.
const openLine = "open"

// clickGap is the shortest time between two clicks the child reports: a
// double click, or a user hammering the icon, asks once.
const clickGap = 2 * time.Second

// maxStateLine bounds one line on the child's stdin.
const maxStateLine = 4 << 10

// Run is `sentinelgo consent-tray`: it shows the states read from in until
// in closes, and writes "open" to out for each click. On macOS it must run
// on the main thread.
func Run(in io.Reader, out io.Writer) error {
	states := make(chan State, 1)
	go readStates(in, states)
	var mu sync.Mutex
	var last time.Time
	open := func() {
		mu.Lock()
		defer mu.Unlock()
		if now := time.Now(); now.Sub(last) >= clickGap {
			last = now
			_, _ = io.WriteString(out, openLine+"\n")
		}
	}
	return runUI(states, open)
}

// runUI is the platform's badge; a var so tests can stand in for it.
var runUI = run

// readStates sends each state line to states, keeping only the newest when
// the badge is slower than the pipe, and closes states at EOF.
func readStates(in io.Reader, states chan State) {
	defer close(states)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 512), maxStateLine)
	for sc.Scan() {
		var s State
		if json.Unmarshal(sc.Bytes(), &s) != nil {
			continue
		}
		s = s.clean()
		select {
		case states <- s:
		default:
			select { // drop the stale one
			case <-states:
			default:
			}
			states <- s
		}
	}
}
