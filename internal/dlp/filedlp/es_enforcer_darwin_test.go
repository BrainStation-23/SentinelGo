package filedlp

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"sentinelgo/internal/dlp/events"
	"sentinelgo/internal/dlp/policy"
)

// fakeES plays the Endpoint Security client for the enforcer: its starts,
// targets and answers.
type fakeES struct {
	*fakeESClient
	mu      sync.Mutex
	handle  func(int, esEvent)
	targets []string
	starts  int
	fail    []string // reasons for the next starts
}

func (f *fakeES) setTargets(p []string) error {
	f.mu.Lock()
	f.targets = slices.Clone(p)
	f.mu.Unlock()
	return nil
}

func (f *fakeES) start(_ string, handle func(int, esEvent)) (esClient, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if len(f.fail) > 0 {
		r := f.fail[0]
		f.fail = f.fail[1:]
		return nil, r
	}
	f.handle = handle
	return f, ""
}

func (f *fakeES) snapshot() (func(int, esEvent), []string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.handle, slices.Clone(f.targets), f.starts
}

func startESEnforcer(t *testing.T, fake *fakeES) (*darwinEnforcer, *recordingSink, string, string) {
	t.Helper()
	drive := fakeMacDrive(t, nil)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	cfgDir := t.TempDir()
	e := New(Options{Sink: sink, Exe: exe, ConfigDir: cfgDir}).(*darwinEnforcer)
	e.esStart = fake.start
	e.Apply(context.Background(), compile(t, macBundle(`, "audit_only": false`, "block")))
	t.Cleanup(e.Stop)
	return e, sink, cfgDir, drive
}

func setESSwitch(t *testing.T, cfgDir, content string) {
	t.Helper()
	p := filepath.Join(cfgDir, ESSwitchFile)
	if content == "-" {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func blockingState(e *darwinEnforcer) string {
	if h := e.Health(); h != nil && h.Blocking != nil {
		return h.Blocking.State
	}
	return ""
}

// sourceFile writes a source outside the drive and returns its copyfile
// event onto the drive.
func sourceFile(t *testing.T, drive, name, content string) esEvent {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return esEvent{Kind: esCopyfile, Target: filepath.Join(drive, name), Source: p, SourceDev: uint64(st.Dev), SourceIno: st.Ino, // #nosec G115 -- a device number
		PID: os.Getpid(), UID: uint32(os.Getuid()), Exe: "/bin/cp", Platform: true, Remaining: time.Minute} // #nosec G115 -- a uid
}

func TestDarwinES_EnforceObserveOff(t *testing.T) {
	fake := &fakeES{fakeESClient: newFakeESClient()}
	e, sink, cfgDir, drive := startESEnforcer(t, fake)

	eventually(t, "not_enabled", func() bool { return blockingState(e) == "unavailable:"+esReasonNotEnabled })
	if _, _, n := fake.snapshot(); n != 0 {
		t.Fatalf("%d starts without the switch", n)
	}
	if cc := e.CopyCorrelation(); cc[MethodOSCopyEvents] != "unsupported:"+esReason {
		t.Errorf("os copy events without the client: %v", cc)
	}

	setESSwitch(t, cfgDir, "enforce")
	eventually(t, "running", func() bool { return blockingState(e) == stateRunning })
	b := e.Health().Blocking
	if b.Marks != 1 || !slices.Equal(b.Channels, []string{policy.ChannelFileRemovable}) {
		t.Errorf("blocking %+v", b)
	}
	if cc := e.CopyCorrelation(); cc[MethodOSCopyEvents] != "supported" {
		t.Errorf("os copy events while enforcing: %v", cc)
	}
	handle, targets, _ := fake.snapshot()
	if !slices.Equal(targets, []string{esTargetPrefix(drive)}) {
		t.Errorf("targets %v", targets)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, esGuardFile)); err != nil {
		t.Errorf("no guard while running: %v", err)
	}

	handle(1, sourceFile(t, drive, "secret.txt", "quarterly TOPSECRET numbers"))
	if fake.answer(t, 1) {
		t.Fatal("a copy of a secret was allowed")
	}
	evs := sink.events()
	if len(evs) != 1 || evs[0].Action != events.ActionBlocked || evs[0].Correlation == nil || evs[0].Correlation.Method != MethodOSCopy {
		t.Fatalf("events %+v", evs)
	}
	handle(2, sourceFile(t, drive, "clean.txt", "nothing to see"))
	if !fake.answer(t, 2) {
		t.Error("a clean copy was denied")
	}
	other := sourceFile(t, drive, "elsewhere.txt", "TOPSECRET")
	other.Target = "/Volumes/Elsewhere/elsewhere.txt"
	handle(3, other)
	if !fake.answer(t, 3) {
		t.Error("a copy off the destinations was denied")
	}
	create := sourceFile(t, drive, "made.txt", "TOPSECRET")
	create.Kind, create.Exe = esCreate, "/usr/bin/python3" // not a copy program
	handle(4, create)
	if !fake.answer(t, 4) {
		t.Error("a create by another program was denied")
	}

	setESSwitch(t, cfgDir, "observe")
	eventually(t, "observe_only", func() bool { return blockingState(e) == "unavailable:"+esReasonObserveOnly })
	handle, _, starts := fake.snapshot()
	if starts != 2 {
		t.Errorf("%d starts: the mode change restarts the client", starts)
	}
	before := len(sink.events())
	handle(10, sourceFile(t, drive, "secret2.txt", "TOPSECRET"))
	if !fake.answer(t, 10) {
		t.Fatal("observe mode blocked")
	}
	if b := e.Health().Blocking; b.WouldBlock != 1 || len(b.Channels) != 0 {
		t.Errorf("observe blocking %+v", b)
	}
	if n := len(sink.events()); n != before {
		t.Errorf("observe mode emitted %d events", n-before)
	}
	if cc := e.CopyCorrelation(); cc[MethodOSCopyEvents] != "unsupported:"+esReason {
		t.Errorf("os copy events while observing: %v", cc)
	}

	setESSwitch(t, cfgDir, "-")
	eventually(t, "not_enabled again", func() bool { return blockingState(e) == "unavailable:"+esReasonNotEnabled })
	if b := e.Health().Blocking; b.WouldBlock != 1 || b.Pending != 0 {
		t.Errorf("kept counters %+v", b)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, esGuardFile)); !os.IsNotExist(err) {
		t.Errorf("a clean stop left the guard: %v", err)
	}
}

func TestDarwinES_StartFailures(t *testing.T) {
	old := esRetryAfter
	esRetryAfter = 0
	t.Cleanup(func() { esRetryAfter = old })

	// Full Disk Access granted later: retried until it starts.
	fake := &fakeES{fakeESClient: newFakeESClient(), fail: []string{esReasonNoFDA, esReasonNoFDA}}
	e, _, cfgDir, _ := startESEnforcer(t, fake)
	setESSwitch(t, cfgDir, "enforce")
	eventually(t, "running after retries", func() bool { return blockingState(e) == stateRunning })
	if _, _, n := fake.snapshot(); n != 3 {
		t.Errorf("%d starts", n)
	}
	e.Stop()

	// A missing entitlement isn't retried until the mode changes.
	fake = &fakeES{fakeESClient: newFakeESClient(), fail: []string{esReasonNotEntitled, esReasonNotEntitled}}
	e, _, cfgDir, _ = startESEnforcer(t, fake)
	setESSwitch(t, cfgDir, "enforce")
	eventually(t, "entitlement_missing", func() bool { return blockingState(e) == "unavailable:"+esReasonNotEntitled })
	time.Sleep(4 * volumePoll)
	if _, _, n := fake.snapshot(); n != 1 {
		t.Errorf("%d starts of a client without the entitlement", n)
	}
	setESSwitch(t, cfgDir, "observe")
	eventually(t, "a second try", func() bool { _, _, n := fake.snapshot(); return n == 2 })
	if s := blockingState(e); s != "unavailable:"+esReasonNotEntitled {
		t.Errorf("state %s", s)
	}
}

func TestDarwinES_CrashLoop(t *testing.T) {
	old := esRetryAfter
	esRetryAfter = 0 // the guard refuses without counting, on every pass
	t.Cleanup(func() { esRetryAfter = old })
	fake := &fakeES{fakeESClient: newFakeESClient()}
	fakeMacDrive(t, nil)
	cfgDir := t.TempDir()
	setESSwitch(t, cfgDir, "enforce")
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(cfgDir, ESSwitchFile), past, past); err != nil {
		t.Fatal(err)
	}
	// Three starts that never stopped cleanly (the agent was killed).
	if err := os.WriteFile(filepath.Join(cfgDir, esGuardFile), []byte("3"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	e := New(Options{Sink: &recordingSink{}, Exe: exe, ConfigDir: cfgDir}).(*darwinEnforcer)
	e.esStart = fake.start
	e.Apply(context.Background(), compile(t, macBundle(`, "audit_only": false`, "block")))
	t.Cleanup(e.Stop)
	eventually(t, "crash_loop", func() bool { return blockingState(e) == "unavailable:"+esReasonCrashLoop })
	if _, _, n := fake.snapshot(); n != 0 {
		t.Errorf("%d starts in a crash loop", n)
	}
	time.Sleep(4 * volumePoll)
	if b, err := os.ReadFile(filepath.Join(cfgDir, esGuardFile)); err != nil || string(b) != "3" {
		t.Errorf("the refusals counted: %q %v", b, err)
	}
	// Writing the switch again lets it start.
	setESSwitch(t, cfgDir, "enforce")
	eventually(t, "running", func() bool { return blockingState(e) == stateRunning })
}
