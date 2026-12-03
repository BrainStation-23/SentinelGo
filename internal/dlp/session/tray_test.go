package session

import (
	"context"
	"strings"
	"sync"
	"testing"

	"sentinelgo/internal/dlp/ipc"
)

// fakeTray records what the helper shows on the consent badge.
type fakeTray struct {
	mu     sync.Mutex
	open   func()
	sets   []ipc.Tray
	closed bool
}

func (f *fakeTray) Set(count int, tooltip string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, ipc.Tray{Count: count, Tooltip: tooltip})
}

func (f *fakeTray) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

func (f *fakeTray) last() (ipc.Tray, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sets) == 0 {
		return ipc.Tray{}, 0
	}
	return f.sets[len(f.sets)-1], len(f.sets)
}

// The service shows the badge in one session; a click comes back with that
// session as the OS identified the helper; losing the service removes it.
func TestTrayBadge(t *testing.T) {
	addr := testAddress(t)
	hub := NewHub(addr, &recordingSink{})
	hub.Apply(context.Background(), nil)
	t.Cleanup(hub.Stop)

	var mu sync.Mutex
	var trays []*fakeTray
	newTray := func(open func()) TrayBadge {
		mu.Lock()
		defer mu.Unlock()
		f := &fakeTray{open: open}
		trays = append(trays, f)
		return f
	}
	tray := func() *fakeTray {
		mu.Lock()
		defer mu.Unlock()
		if len(trays) == 0 {
			return nil
		}
		return trays[0]
	}
	clicks := make(chan string, 4)
	hub.OnTrayOpen(func(s string) { clicks <- s })

	if err := hub.SetTray("nobody", ipc.Tray{Count: 1}); err != ErrNoHelper {
		t.Fatalf("SetTray without a helper = %v", err)
	}
	startHelperWith(t, HelperOptions{Addr: addr, NewTray: newTray})
	eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })
	sess := hub.Sessions()[0].SessionID

	// A count of 0 before any badge starts nothing.
	if err := hub.SetTray(sess, ipc.Tray{}); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("é", ipc.MaxTrayTooltip) // two bytes each
	if err := hub.SetTray(sess, ipc.Tray{Count: 2, Tooltip: long}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the badge", func() bool { return tray() != nil })
	eventually(t, "the count", func() bool { s, _ := tray().last(); return s.Count == 2 })
	if s, _ := tray().last(); len(s.Tooltip) > ipc.MaxTrayTooltip || !strings.HasPrefix(long, s.Tooltip) {
		t.Errorf("tooltip not clipped on a character: %d bytes", len(s.Tooltip))
	}
	if _, n := tray().last(); n != 1 {
		t.Errorf("the empty badge reached the tray: %d sets", n)
	}

	tray().open()
	if got := <-clicks; got != sess {
		t.Errorf("click from session %q, want %q", got, sess)
	}

	hub.Stop() // the helper loses the service
	eventually(t, "the badge to go", func() bool { s, _ := tray().last(); return s.Count == 0 })
}

// A helper that can't show a badge ignores the message.
func TestTrayBadge_NoTray(t *testing.T) {
	addr := testAddress(t)
	hub := NewHub(addr, &recordingSink{})
	hub.Apply(context.Background(), nil)
	t.Cleanup(hub.Stop)
	startHelperWith(t, HelperOptions{Addr: addr})
	eventually(t, "the helper to connect", func() bool { return connectedHelpers(hub) == 1 })
	if err := hub.SetTray(hub.Sessions()[0].SessionID, ipc.Tray{Count: 1}); err != nil {
		t.Fatal(err)
	}
	if connectedHelpers(hub) != 1 {
		t.Error("the helper dropped the connection")
	}
}

func TestClipTooltip(t *testing.T) {
	if got := ipc.ClipTooltip("short"); got != "short" {
		t.Errorf("ClipTooltip(short) = %q", got)
	}
	s := strings.Repeat("a", ipc.MaxTrayTooltip-1) + "é"
	if got := ipc.ClipTooltip(s); got != strings.Repeat("a", ipc.MaxTrayTooltip-1) {
		t.Errorf("ClipTooltip split a character: %q", got[len(got)-2:])
	}
}
