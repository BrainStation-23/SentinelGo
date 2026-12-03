package tray

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The icon resource is a BITMAPINFOHEADER of the doubled height, BGRA rows
// bottom-up, then the AND mask; and Windows turns it into an HICON.
func TestIconResource(t *testing.T) {
	for _, size := range []int{16, 20, 24, 32} {
		res := iconResource(size, 1)
		mask := ((size + 31) / 32) * 4 * size
		if len(res) != 40+size*size*4+mask {
			t.Fatalf("size %d: %d bytes", size, len(res))
		}
		if h := binary.LittleEndian.Uint32(res[8:]); int(h) != size*2 {
			t.Errorf("size %d: height %d", size, h)
		}
		if h := makeIcon(size, 1); h == 0 {
			t.Errorf("size %d: CreateIconFromResourceEx failed", size)
		} else {
			_, _, _ = procDestroyIcon.Call(h)
		}
	}
}

// shellCall is one Shell_NotifyIcon call the fake taskbar saw.
type shellCall struct {
	op   uintptr
	icon uintptr
	tip  string
}

// fakeShell stands in for the taskbar; fail makes the next calls of an op
// fail.
type fakeShell struct {
	mu    sync.Mutex
	calls []shellCall
	fail  map[uintptr]bool
}

func useFakeShell(t *testing.T) *fakeShell {
	t.Helper()
	f := &fakeShell{fail: map[uintptr]bool{}}
	old := shellNotifyIcon
	shellNotifyIcon = func(op uintptr, d *notifyIconData) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, shellCall{op: op, icon: d.HIcon, tip: windows.UTF16ToString(d.SzTip[:])})
		return !f.fail[op]
	}
	t.Cleanup(func() { shellNotifyIcon = old })
	return f
}

func (f *fakeShell) ops() []uintptr {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]uintptr, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.op
	}
	return out
}

func (f *fakeShell) last() shellCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return shellCall{}
	}
	return f.calls[len(f.calls)-1]
}

func (f *fakeShell) setFail(op uintptr, fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[op] = fail
}

func (f *fakeShell) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func sameOps(got []uintptr, want ...uintptr) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// apply adds the icon, updates its tooltip without a new icon, swaps the
// icon when the count changes, adds it again when it went missing, and
// removes it at 0.
func TestWinTrayApply(t *testing.T) {
	f := useFakeShell(t)
	tr := &winTray{hwnd: 1, size: 16}
	t.Cleanup(tr.remove)

	tr.apply(State{Count: 2, Tooltip: "two"})
	if got := f.ops(); !sameOps(got, nimAdd, nimSetVersion) || tr.shown != 2 || tr.icon == 0 {
		t.Fatalf("first apply: ops %v, shown %d, icon %x", got, tr.shown, tr.icon)
	}
	if c := f.last(); c.tip != "two" || c.icon != tr.icon {
		t.Errorf("add = %+v", c)
	}
	icon := tr.icon

	f.reset()
	tr.apply(State{Count: 2, Tooltip: "still two"})
	if got := f.ops(); !sameOps(got, nimModify) || tr.icon != icon || f.last().tip != "still two" {
		t.Errorf("same count: ops %v, icon changed %v", got, tr.icon != icon)
	}

	f.reset()
	tr.apply(State{Count: 3, Tooltip: "three"})
	if got := f.ops(); !sameOps(got, nimModify) || tr.icon == icon || tr.shown != 3 {
		t.Errorf("new count: ops %v, new icon %v, shown %d", got, tr.icon != icon, tr.shown)
	}

	// Explorer lost the icon: modify fails, so it is added again.
	f.reset()
	f.setFail(nimModify, true)
	tr.apply(State{Count: 4, Tooltip: "four"})
	f.setFail(nimModify, false)
	if got := f.ops(); !sameOps(got, nimModify, nimAdd, nimSetVersion) || tr.shown != 4 {
		t.Errorf("missing icon: ops %v, shown %d", got, tr.shown)
	}

	f.reset()
	tr.apply(State{})
	if got := f.ops(); !sameOps(got, nimDelete) || tr.shown != 0 || tr.icon != 0 {
		t.Errorf("count 0: ops %v, shown %d, icon %x", got, tr.shown, tr.icon)
	}

	// Removing what isn't there calls nothing.
	f.reset()
	tr.remove()
	if got := f.ops(); len(got) != 0 {
		t.Errorf("remove without an icon: ops %v", got)
	}
}

// When the taskbar refuses the icon, nothing counts as shown, so the next
// state tries to add it again.
func TestWinTrayApply_AddFails(t *testing.T) {
	f := useFakeShell(t)
	tr := &winTray{hwnd: 1, size: 16}
	t.Cleanup(tr.remove)
	f.setFail(nimAdd, true)
	tr.apply(State{Count: 1, Tooltip: "one"})
	if tr.shown != 0 {
		t.Fatalf("shown = %d after a refused add", tr.shown)
	}
	f.setFail(nimAdd, false)
	f.reset()
	tr.apply(State{Count: 1, Tooltip: "one"})
	if got := f.ops(); !sameOps(got, nimAdd, nimSetVersion) || tr.shown != 1 {
		t.Errorf("retry: ops %v, shown %d", got, tr.shown)
	}
}

// The window procedure opens on a click, the keyboard or the context menu,
// ignores the rest of the icon's messages, applies a waiting state, and
// adds the icon again when Explorer restarts.
func TestWndProc(t *testing.T) {
	f := useFakeShell(t)
	opens := 0
	tr := &winTray{hwnd: 1, size: 16, taskbarCreated: 0xC123, open: func() { opens++ }}
	old := theTray
	theTray = tr
	t.Cleanup(func() { theTray = old; tr.remove() })

	for _, ev := range []uintptr{ninSelect, ninKeySelect, ninBalloonUserClick, wmContextMenu, 0x0200 /* WM_MOUSEMOVE */} {
		if r := wndProc(1, msgTray, 0, ev); r != 0 {
			t.Errorf("event %#x returned %d", ev, r)
		}
	}
	if opens != 4 {
		t.Errorf("opens = %d, want 4 (the mouse move doesn't open)", opens)
	}

	tr.mu.Lock()
	tr.pending = &State{Count: 2, Tooltip: "two"}
	tr.mu.Unlock()
	wndProc(1, msgState, 0, 0)
	if tr.shown != 2 || tr.pending != nil {
		t.Fatalf("msgState: shown %d, pending %v", tr.shown, tr.pending)
	}
	wndProc(1, msgState, 0, 0) // nothing pending: nothing happens
	if tr.shown != 2 {
		t.Errorf("an empty msgState changed the icon")
	}

	f.reset()
	wndProc(1, tr.taskbarCreated, 0, 0)
	if got := f.ops(); !sameOps(got, nimAdd, nimSetVersion) || tr.shown != 2 || f.last().tip != "two" {
		t.Errorf("TaskbarCreated: ops %v, shown %d", got, tr.shown)
	}

	theTray = nil // no tray: the default procedure answers
	_ = wndProc(1, 0x0400, 0, 0)
}

// run shows each state from the pipe through a real hidden window, reports
// clicks from its message loop, and removes the icon and returns when the
// pipe closes.
func TestRunWindows(t *testing.T) {
	f := useFakeShell(t)
	old := theTray
	t.Cleanup(func() { theTray = old })

	states := make(chan State)
	opened := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- run(states, func() { opened <- struct{}{} }) }()

	states <- State{Count: 2, Tooltip: "two"}
	waitFor(t, "the icon", func() bool { return f.last().op == nimSetVersion })
	if tr := theTray; tr == nil || tr.size < 16 || tr.size > 64 {
		t.Fatalf("tray = %+v", theTray)
	}

	_, _, _ = procPostMessageW.Call(theTray.hwnd, msgTray, 0, ninSelect)
	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("a click didn't open")
	}

	close(states)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run didn't return after the pipe closed")
	}
	if c := f.last(); c.op != nimDelete {
		t.Errorf("last call = %+v, want the icon removed", c)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The badge process gets no console window in the user's session.
func TestSelfCommandHidesWindow(t *testing.T) {
	cmd := selfCommand()
	if cmd == nil {
		t.Fatal("no command")
	}
	if len(cmd.Args) != 2 || cmd.Args[1] != Command {
		t.Errorf("args = %v", cmd.Args)
	}
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags&createNoWindow == 0 {
		t.Errorf("SysProcAttr = %+v", cmd.SysProcAttr)
	}
}

func TestCopyUTF16(t *testing.T) {
	var short [4]uint16
	copyUTF16(short[:], "abcdef")
	if got := windows.UTF16ToString(short[:]); got != "abc" {
		t.Errorf("clipped = %q, want abc and a terminator", got)
	}
	var buf [8]uint16
	copyUTF16(buf[:], "a\x00b") // not representable: left empty
	if buf[0] != 0 {
		t.Errorf("a string with NUL was copied: %v", buf)
	}
}
