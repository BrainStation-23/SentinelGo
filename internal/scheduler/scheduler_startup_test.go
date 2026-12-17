package scheduler

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"sentinelgo/internal/config"
	authsvc "sentinelgo/internal/service/auth"
)

// startupLog records when each task's handler starts and ends.
type startupLog struct {
	mu     sync.Mutex
	starts map[string]time.Time
	ends   map[string]time.Time
	order  []string
}

func newStartupLog() *startupLog {
	return &startupLog{starts: map[string]time.Time{}, ends: map[string]time.Time{}}
}

func (l *startupLog) handler(name string, d time.Duration) TaskHandler {
	return func(ctx context.Context, _ *config.Config, _ *authsvc.Service) error {
		l.mu.Lock()
		l.starts[name] = time.Now()
		l.order = append(l.order, name)
		l.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
		l.mu.Lock()
		l.ends[name] = time.Now()
		l.mu.Unlock()
		return nil
	}
}

func (l *startupLog) started(name string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.starts[name]
	return t, ok
}

func (l *startupLog) ended(name string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.ends[name]
	return t, ok
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func shortFirstGroupWait(t *testing.T, d time.Duration) {
	t.Helper()
	prev := firstGroupWait
	firstGroupWait = d
	t.Cleanup(func() { firstGroupWait = prev })
}

// The startup order follows registration, the same on every start (#673).
func TestTaskOrder_FollowsRegistrationOrder(t *testing.T) {
	names := []string{"token-refresh", "auto-update", "agent-info-update", "software-sync",
		"services-collect", "dlp-event-sync", "dlp-policy-sync", "package-sync",
		"yara-ruleset-sync", "yara-event-sync", "yara-scan-scheduler"}
	for range 50 {
		s := NewScheduler()
		for _, n := range names {
			if err := s.AddTask(&Task{Name: n, Enabled: true}); err != nil {
				t.Fatal(err)
			}
		}
		if !slices.Equal(s.taskOrder, names) {
			t.Fatalf("taskOrder = %v, want %v", s.taskOrder, names)
		}
	}
}

func TestTaskOrder_DependenciesFirst(t *testing.T) {
	s := NewScheduler()
	for _, task := range []*Task{
		{Name: "a"},
		{Name: "b", Dependencies: []string{"c"}},
		{Name: "c"},
	} {
		// c isn't registered when b is added, so b's AddTask fails; register
		// c first in that case, as callers must.
		if err := s.AddTask(task); err != nil {
			if task.Name != "b" {
				t.Fatal(err)
			}
		}
	}
	if err := s.AddTask(&Task{Name: "d", Dependencies: []string{"c"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTask(&Task{Name: "e", Dependencies: []string{"d"}}); err != nil {
		t.Fatal(err)
	}
	want := []string{"a", "c", "d", "e"}
	if !slices.Equal(s.taskOrder, want) {
		t.Fatalf("taskOrder = %v, want %v", s.taskOrder, want)
	}
	if !slices.Equal(s.registered, want) {
		t.Fatalf("a failed AddTask must not stay registered: %v", s.registered)
	}
}

// InitialRunFirst tasks start together, before the queue, and the queue
// starts after they finish (#673).
func TestRunInitialTasks_FirstGroupRunsInParallelBeforeQueue(t *testing.T) {
	shortFirstGroupWait(t, time.Minute)
	l := newStartupLog()
	s := NewScheduler()
	const work = 200 * time.Millisecond
	for _, task := range []*Task{
		{Name: "queued-1", Enabled: true, Handler: l.handler("queued-1", 0)},
		{Name: "inv-a", Enabled: true, InitialRun: InitialRunFirst, Handler: l.handler("inv-a", work)},
		{Name: "queued-2", Enabled: true, Handler: l.handler("queued-2", 0)},
		{Name: "inv-b", Enabled: true, InitialRun: InitialRunFirst, Handler: l.handler("inv-b", work)},
		{Name: "inv-c", Enabled: true, InitialRun: InitialRunFirst, Handler: l.handler("inv-c", work)},
	} {
		if err := s.AddTask(task); err != nil {
			t.Fatal(err)
		}
	}
	begin := time.Now()
	if err := s.Start(&config.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()

	if !waitFor(t, 5*time.Second, func() bool { _, ok := l.ended("queued-2"); return ok }) {
		t.Fatal("queued tasks did not run")
	}

	var lastFirstEnd time.Time
	for _, n := range []string{"inv-a", "inv-b", "inv-c"} {
		end, ok := l.ended(n)
		if !ok {
			t.Fatalf("%s did not run", n)
		}
		if end.After(lastFirstEnd) {
			lastFirstEnd = end
		}
	}
	// Parallel: about one work period, not three.
	if took := lastFirstEnd.Sub(begin); took >= 3*work {
		t.Errorf("inventory group took %v, want about %v (in parallel)", took, work)
	}
	for _, n := range []string{"queued-1", "queued-2"} {
		st, _ := l.started(n)
		if st.Before(lastFirstEnd) {
			t.Errorf("%s started before the inventory group finished", n)
		}
	}
	l.mu.Lock()
	order := slices.Clone(l.order)
	l.mu.Unlock()
	if i, j := slices.Index(order, "queued-1"), slices.Index(order, "queued-2"); i > j {
		t.Errorf("queued tasks ran out of registration order: %v", order)
	}
}

// A hung InitialRunFirst task holds the queue back no longer than the cap.
func TestRunInitialTasks_QueueStartsAfterCap(t *testing.T) {
	shortFirstGroupWait(t, 100*time.Millisecond)
	l := newStartupLog()
	s := NewScheduler()
	for _, task := range []*Task{
		{Name: "hung", Enabled: true, InitialRun: InitialRunFirst, Handler: l.handler("hung", time.Hour)},
		{Name: "queued", Enabled: true, Handler: l.handler("queued", 0)},
	} {
		if err := s.AddTask(task); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Start(&config.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	defer s.Stop() // cancels the hung handler's ctx

	if !waitFor(t, 5*time.Second, func() bool { _, ok := l.ended("queued"); return ok }) {
		t.Fatal("queued task did not run after the cap")
	}
	if _, ok := l.ended("hung"); ok {
		t.Fatal("hung task should still be running")
	}
}

// InitialRunSkip tasks get no startup run (#674).
func TestRunInitialTasks_SkipHasNoStartupRun(t *testing.T) {
	l := newStartupLog()
	s := NewScheduler()
	for _, task := range []*Task{
		{Name: "skipped", Enabled: true, InitialRun: InitialRunSkip, Handler: l.handler("skipped", 0)},
		{Name: "queued", Enabled: true, Handler: l.handler("queued", 0)},
	} {
		if err := s.AddTask(task); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Start(&config.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()

	if !waitFor(t, 5*time.Second, func() bool { _, ok := l.ended("queued"); return ok }) {
		t.Fatal("queued task did not run")
	}
	if _, ok := l.started("skipped"); ok {
		t.Fatal("InitialRunSkip task ran at start")
	}
}

// A disabled InitialRunFirst task doesn't run, and doesn't hold the queue.
func TestRunInitialTasks_DisabledFirstTaskIgnored(t *testing.T) {
	shortFirstGroupWait(t, time.Hour)
	l := newStartupLog()
	s := NewScheduler()
	for _, task := range []*Task{
		{Name: "off", Enabled: false, InitialRun: InitialRunFirst, Handler: l.handler("off", 0)},
		{Name: "queued", Enabled: true, Handler: l.handler("queued", 0)},
	} {
		if err := s.AddTask(task); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Start(&config.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if !waitFor(t, 5*time.Second, func() bool { _, ok := l.ended("queued"); return ok }) {
		t.Fatal("queued task did not run")
	}
	if _, ok := l.started("off"); ok {
		t.Fatal("disabled task ran")
	}
}

// Stopping while the queue waits for the inventory group returns promptly.
func TestRunInitialTasks_StopWhileWaiting(t *testing.T) {
	shortFirstGroupWait(t, time.Hour)
	l := newStartupLog()
	s := NewScheduler()
	for _, task := range []*Task{
		{Name: "slow", Enabled: true, InitialRun: InitialRunFirst, Handler: l.handler("slow", time.Hour)},
		{Name: "queued", Enabled: true, Handler: l.handler("queued", 0)},
	} {
		if err := s.AddTask(task); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Start(&config.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, 5*time.Second, func() bool { _, ok := l.started("slow"); return ok }) {
		t.Fatal("slow task did not start")
	}
	done := make(chan struct{})
	go func() { s.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return")
	}
	if _, ok := l.started("queued"); ok {
		t.Fatal("queued task ran after Stop")
	}
}

// A task with dependencies runs queued even if marked InitialRunFirst, so it
// still runs after its dependencies.
func TestRunsFirst_DependenciesForceQueue(t *testing.T) {
	if runsFirst(&Task{InitialRun: InitialRunFirst, Dependencies: []string{"x"}}) {
		t.Fatal("a task with dependencies must not run in the first group")
	}
	if !runsFirst(&Task{InitialRun: InitialRunFirst}) {
		t.Fatal("InitialRunFirst without dependencies should run first")
	}
}

// The default tasks: agent-info first, auto-update with no startup run.
func TestCreateDefaultTasks_StartupModes(t *testing.T) {
	modes := map[string]InitialRun{}
	for _, task := range CreateDefaultTasks() {
		modes[task.Name] = task.InitialRun
	}
	if modes["agent-info-update"] != InitialRunFirst {
		t.Error("agent-info-update should run first at start")
	}
	if modes["auto-update"] != InitialRunSkip {
		t.Error("auto-update should have no startup run")
	}
	if modes["token-refresh"] != InitialRunQueued {
		t.Error("token-refresh should stay queued")
	}
}
