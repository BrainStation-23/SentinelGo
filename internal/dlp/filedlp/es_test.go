package filedlp

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestESAnswerWait(t *testing.T) {
	for _, tc := range []struct {
		policy, remaining, want time.Duration
	}{
		{5 * time.Second, 60 * time.Second, 5 * time.Second},   // the policy's wait
		{10 * time.Second, 12 * time.Second, 9 * time.Second},  // a quarter of what's left kept
		{10 * time.Second, 40 * time.Second, 10 * time.Second}, // margin capped at 5s, policy smaller
		{10 * time.Second, 13 * time.Second, 13*time.Second - 3250*time.Millisecond},
		{5 * time.Second, 400 * time.Millisecond, 200 * time.Millisecond}, // the minimum margin
		{5 * time.Second, 240 * time.Millisecond, 0},                      // too little left: at once
		{5 * time.Second, 0, 0},
		{5 * time.Second, -time.Second, 0}, // past the deadline already
	} {
		if got := esAnswerWait(tc.policy, tc.remaining); got != tc.want {
			t.Errorf("esAnswerWait(%v, %v) = %v, want %v", tc.policy, tc.remaining, got, tc.want)
		}
	}
	if esPolicyWait(0) != esMinWait || esPolicyWait(60000) != esMaxWait || esPolicyWait(3000) != 3*time.Second {
		t.Error("esPolicyWait bounds")
	}
}

func TestReadESMode(t *testing.T) {
	dir := t.TempDir()
	if readESMode(dir) != esOff || readESMode("") != esOff {
		t.Fatal("no switch: off")
	}
	for content, want := range map[string]esMode{"": esObserve, "observe": esObserve, "enforce\n": esEnforce, " enforce ": esEnforce, "ENFORCE": esObserve, "junk": esObserve} {
		if err := os.WriteFile(filepath.Join(dir, ESSwitchFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := readESMode(dir); got != want {
			t.Errorf("%q: %v, want %v", content, got, want)
		}
	}
}

func TestESClientReason(t *testing.T) {
	for result, want := range map[int]string{3: esReasonNotEntitled, 4: esReasonNoFDA, 5: esReasonNotRoot, 6: esReasonTooMany, 1: esReasonError, 2: esReasonError} {
		if got := esClientReason(result); got != want {
			t.Errorf("%d: %s, want %s", result, got, want)
		}
	}
	for reason, want := range map[string]bool{esReasonNoFDA: true, esReasonTooMany: true, esReasonError: true, esReasonCrashLoop: true,
		esReasonNotEntitled: false, esReasonNotRoot: false, esReasonTooOld: false} {
		if esRetryable(reason) != want {
			t.Errorf("esRetryable(%s) = %v", reason, !want)
		}
	}
}

func TestESGuard(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	g := newESGuard(dir)
	g.now = func() time.Time { return now }
	var never time.Time
	for i := 0; i < esGuardStarts; i++ {
		if err := g.start(never); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if err := g.start(never); err != errESCrashLoop {
		t.Fatalf("after %d unclean starts: %v", esGuardStarts, err)
	}
	// Writing the switch again resets the count.
	if err := g.start(now.Add(time.Second)); err != nil {
		t.Fatalf("after the switch changed: %v", err)
	}
	g.clean()
	if _, err := os.Stat(filepath.Join(dir, esGuardFile)); !os.IsNotExist(err) {
		t.Fatalf("clean left the file: %v", err)
	}
	for i := 0; i < esGuardStarts; i++ {
		_ = g.start(never)
	}
	// The window passing resets it too.
	g.now = func() time.Time { return now.Add(esGuardWindow + time.Hour) }
	if err := g.start(never); err != nil {
		t.Fatalf("after the window: %v", err)
	}
	// No config directory: no guard.
	if err := newESGuard("").start(never); err != nil {
		t.Fatal(err)
	}
}

func TestLatencies(t *testing.T) {
	var l latencies
	if p, m := l.p99Max(); p != 0 || m != 0 {
		t.Fatal("empty")
	}
	for i := 1; i <= 100; i++ {
		l.add(time.Duration(i) * time.Millisecond)
	}
	if p, m := l.p99Max(); p != 99 || m != 100 {
		t.Errorf("p99 %d max %d", p, m)
	}
	for i := 0; i < esLatencyRing; i++ {
		l.add(time.Millisecond)
	}
	if p, m := l.p99Max(); p != 1 || m != 100 {
		t.Errorf("after the ring turned: p99 %d max %d", p, m)
	}
}

func TestIsMacCopyProgram(t *testing.T) {
	for _, tc := range []struct {
		ev   esEvent
		want bool
	}{
		{esEvent{Exe: "/bin/cp", Platform: true}, true},
		{esEvent{Exe: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", Platform: true}, true},
		{esEvent{Exe: "/usr/bin/ditto", Platform: true}, true},
		{esEvent{Exe: "/Users/alice/bin/cp", Platform: false}, false}, // a borrowed name
		{esEvent{Exe: "/usr/bin/python3", Platform: true}, false},
	} {
		if got := isMacCopyProgram(tc.ev); got != tc.want {
			t.Errorf("%+v: %v", tc.ev, got)
		}
	}
	for p, want := range map[string]bool{"/Users/alice/report.pdf": true, "/System/Library/x": false, "/usr/lib/x.dylib": false,
		"/private/var/folders/xy/cache": false, "relative": false, "/Volumes/Data/x": true} {
		if macCandidatePath(p) != want {
			t.Errorf("macCandidatePath(%s) = %v", p, !want)
		}
	}
	if esTargetPrefix("/Volumes/USB") != "/Volumes/USB/" || esTargetPrefix("/Volumes/USB/") != "/Volumes/USB/" {
		t.Error("esTargetPrefix")
	}
}

// fakeESClient records the answers.
type fakeESClient struct {
	mu      sync.Mutex
	answers map[int][]bool
	ch      chan int
}

func newFakeESClient() *fakeESClient {
	return &fakeESClient{answers: map[int][]bool{}, ch: make(chan int, 1024)}
}

func (f *fakeESClient) setTargets([]string) error { return nil }
func (f *fakeESClient) subscribe() error          { return nil }
func (f *fakeESClient) close()                    {}
func (f *fakeESClient) respond(id int, allow bool) {
	f.mu.Lock()
	f.answers[id] = append(f.answers[id], allow)
	f.mu.Unlock()
	f.ch <- id
}

// answer waits for id's answer.
func (f *fakeESClient) answer(t *testing.T, id int) bool {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		f.mu.Lock()
		a := f.answers[id]
		f.mu.Unlock()
		if len(a) > 1 {
			t.Fatalf("id %d answered %d times", id, len(a))
		}
		if len(a) == 1 {
			return a[0]
		}
		select {
		case <-f.ch:
		case <-deadline:
			t.Fatalf("no answer for %d", id)
		}
	}
}

func TestESHook(t *testing.T) {
	long := esEvent{Kind: esCopyfile, Target: "/Volumes/USB/x", Source: "/Users/a/x", Remaining: time.Minute}
	judged := make(chan bool, 16)
	newHook := func(mode esMode, verdict bool, delay time.Duration) (*esHook, *fakeESClient) {
		c := newFakeESClient()
		h := newESHook(mode, func(ev esEvent) bool { return ev.Target != "" }, func(ctx context.Context, _ esEvent, observe bool) bool {
			judged <- observe
			select {
			case <-time.After(delay):
			case <-ctx.Done():
			}
			return verdict
		})
		h.client = c
		return h, c
	}

	h, c := newHook(esEnforce, true, 0)
	h.handle(1, long)
	if c.answer(t, 1) {
		t.Error("enforce: a blocking verdict was allowed")
	}
	if <-judged {
		t.Error("enforce judged as observe")
	}
	h.handle(2, esEvent{Kind: esCreate, Remaining: time.Minute}) // not relevant
	if !c.answer(t, 2) {
		t.Error("irrelevant event denied")
	}
	h.handle(3, esEvent{Kind: esCopyfile, Target: "/Volumes/USB/y", Remaining: 100 * time.Millisecond}) // no time to judge
	if !c.answer(t, 3) {
		t.Error("event near its deadline denied")
	}
	var b BlockingHealth
	h.health(&b)
	if b.Denied != 1 || b.Allowed != 2 || b.WouldBlock != 0 || b.AnswerMaxMs < 0 {
		t.Errorf("enforce health %+v", b)
	}
	h.stop()

	h, c = newHook(esObserve, true, 0)
	h.handle(1, long)
	if !c.answer(t, 1) {
		t.Error("observe blocked")
	}
	if !<-judged {
		t.Error("observe judged with effects")
	}
	b = BlockingHealth{}
	h.health(&b)
	if b.WouldBlock != 1 || b.Denied != 0 {
		t.Errorf("observe health %+v", b)
	}
	h.stop()

	// A slow decision is answered allow by the timer, and stop answers what
	// is still held.
	h, c = newHook(esEnforce, true, time.Hour)
	h.setPolicyWait(int(esMinWait / time.Millisecond))
	h.handle(1, long)
	if !c.answer(t, 1) {
		t.Error("timed out decision denied")
	}
	h.setPolicyWait(int(esMaxWait / time.Millisecond))
	h.handle(2, long)
	<-judged
	<-judged
	h.stop()
	if !c.answer(t, 2) {
		t.Error("stop denied a held event")
	}
	h.handle(3, long)
	if !c.answer(t, 3) {
		t.Error("an event after stop denied")
	}
}
