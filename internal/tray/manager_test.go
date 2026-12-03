package tray

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain doubles as the badge process: with SENTINELGO_TRAY_CHILD set,
// the test binary reads states like `sentinelgo consent-tray` does, records
// them to the file it names, clicks once for a count of 7, and exits at a
// count of 99 (a crash) or at EOF.
func TestMain(m *testing.M) {
	if os.Getenv("SENTINELGO_TRAY_HANG") != "" {
		time.Sleep(time.Minute) // never reads its stdin
		os.Exit(0)
	}
	if path := os.Getenv("SENTINELGO_TRAY_CHILD"); path != "" {
		os.Exit(fakeChild(path))
	}
	os.Exit(m.Run())
}

func fakeChild(path string) int {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 2
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var s State
		if json.Unmarshal(sc.Bytes(), &s) != nil {
			continue
		}
		_, _ = fmt.Fprintf(f, "%d\n", s.Count)
		if s.Count == 7 {
			fmt.Println(openLine)
		}
		if s.Count == 99 {
			return 3
		}
	}
	_, _ = fmt.Fprintln(f, "eof")
	return 0
}

type childLog struct {
	path   string
	starts int
	mu     sync.Mutex
}

func newManager(t *testing.T, open func()) (*Manager, *childLog) {
	t.Helper()
	l := &childLog{path: t.TempDir() + "/child.log"}
	m := NewManager(open)
	m.command = func() *exec.Cmd {
		l.mu.Lock()
		l.starts++
		l.mu.Unlock()
		cmd := exec.Command(os.Args[0], "-test.run=^$") // #nosec G204 -- the test binary
		cmd.Env = append(os.Environ(), "SENTINELGO_TRAY_CHILD="+l.path)
		return cmd
	}
	t.Cleanup(m.Close)
	return m, l
}

func (l *childLog) read() string {
	b, _ := os.ReadFile(l.path)
	return string(b)
}

func (l *childLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.starts
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The process starts with the first count, gets each change once, reports
// clicks, and ends at 0.
func TestManager(t *testing.T) {
	clicks := make(chan struct{}, 4)
	m, l := newManager(t, func() { clicks <- struct{}{} })

	m.Set(0, "")
	if l.count() != 0 {
		t.Fatal("a count of 0 started the badge")
	}
	m.Set(1, "one")
	// States sent faster than the badge reads them merge into the newest,
	// so wait for this one before the next.
	eventually(t, "the first state", func() bool { return l.read() == "1\n" })
	m.Set(1, "one") // unchanged: not sent again
	m.Set(7, "seven")
	select {
	case <-clicks:
	case <-time.After(10 * time.Second):
		t.Fatal("no click")
	}
	m.Set(0, "")
	eventually(t, "the badge to end", func() bool { return l.read() == "1\n7\neof\n" })
	if l.count() != 1 {
		t.Errorf("started %d times, want 1", l.count())
	}

	m.Set(2, "two") // starts again
	eventually(t, "a new badge", func() bool { return l.count() == 2 })
}

// A badge process that dies isn't restarted before restartAfter.
func TestManager_RestartWaits(t *testing.T) {
	old := restartAfter
	t.Cleanup(func() { restartAfter = old })
	restartAfter = time.Hour
	m, l := newManager(t, nil)
	m.Set(99, "crash")
	eventually(t, "the crash to be seen", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.child == nil && !m.failedAt.IsZero()
	})
	m.Set(1, "again")
	if l.count() != 1 {
		t.Errorf("restarted %d times within restartAfter", l.count()-1)
	}

	restartAfter = 0
	m.Set(1, "again")
	if l.count() != 2 {
		t.Errorf("not restarted after restartAfter: %d starts", l.count())
	}
}

// After Close nothing starts.
func TestManager_Closed(t *testing.T) {
	m, l := newManager(t, nil)
	m.Set(1, "x")
	m.Close()
	eventually(t, "the badge to end", func() bool { return l.read() == "1\neof\n" })
	m.Set(2, "y")
	if l.count() != 1 {
		t.Error("a closed manager started the badge")
	}
}

// A badge process that stops reading never blocks Set, which runs on the
// helper's IPC read loop; Close still ends it.
func TestManager_HungChildDoesntBlock(t *testing.T) {
	m := NewManager(nil)
	m.command = func() *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^$") // #nosec G204 -- the test binary
		cmd.Env = append(os.Environ(), "SENTINELGO_TRAY_HANG=1")
		return cmd
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; i <= 5000; i++ {
			m.Set(i%900+1, strings.Repeat("x", MaxTooltip))
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Set blocked on a child that doesn't read")
	}
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(stopWait + 5*time.Second):
		t.Fatal("Close didn't end a hung child")
	}
}

// A badge that can't start is retried only after restartAfter.
func TestManager_StartFails(t *testing.T) {
	old := restartAfter
	t.Cleanup(func() { restartAfter = old })
	restartAfter = time.Hour
	for name, command := range map[string]func() *exec.Cmd{
		"no executable": func() *exec.Cmd { return nil },
		"won't start":   func() *exec.Cmd { return exec.Command(t.TempDir() + "/missing") }, // #nosec G204 -- a path that doesn't exist
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			m := NewManager(nil)
			m.command = func() *exec.Cmd { calls++; return command() }
			m.Set(1, "x")
			m.Set(1, "x")
			if calls != 1 || m.child != nil || m.failedAt.IsZero() {
				t.Errorf("calls %d, child %v, failedAt %v", calls, m.child, m.failedAt)
			}
			m.Close()
		})
	}
}
