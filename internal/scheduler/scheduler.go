package scheduler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/emergencylog"
	"sentinelgo/internal/osinfo"
	"sentinelgo/internal/osinfo/power"
	"sentinelgo/internal/osinfo/shared"
	"sentinelgo/internal/sanitize"
	agentsvc "sentinelgo/internal/service/agent"
	authsvc "sentinelgo/internal/service/auth"
	"sentinelgo/internal/service/rpcutil"
	swsvc "sentinelgo/internal/service/software"
	"sentinelgo/internal/startup"
	"sentinelgo/internal/updater"
)

// agentInfoForceResend is the maximum time between agent-info uploads even
// when the system fingerprint has not changed.
const agentInfoForceResend = 1 * time.Hour

var (
	agentInfoMu    sync.Mutex
	agentLastHash  string
	agentLastForce time.Time
)

// powerWindow accumulates CPU usage between successful inventory uploads
// for power_telemetry (#198). It is sampled on every agent-info tick and
// only reset after an upload succeeds.
var powerWindow power.Window

// samplePowerWindow adds the time since the previous agent-info tick to
// powerWindow, and the measured power draw where the OS reports it (#199).
// A failed CPU read is skipped; the next one covers the gap.
func samplePowerWindow(now time.Time) {
	if t, err := power.ReadCPUTimes(); err == nil {
		powerWindow.Sample(now, t, power.ReadPower())
	}
}

// stableMDM is the MDM block without its collection time, which changes on
// every run and would otherwise force an upload each cycle.
func stableMDM(m *shared.MDMInfo) *shared.MDMInfo {
	if m == nil {
		return nil
	}
	c := *m
	c.CollectedAt = time.Time{}
	return &c
}

// sysInfoFingerprint hashes the stable (non-volatile) fields of SystemInfo.
// Volatile fields (CPU/memory/disk usage, uptime, timestamp) are excluded so
// that normal telemetry churn does not trigger a redundant upload every cycle.
func sysInfoFingerprint(s *shared.SystemInfo) string {
	fp := struct {
		Hostname        string
		SerialNumber    string
		SerialSource    string
		AssetTag        string
		HardwareModel   string
		MACAddress      string
		FQDN            string
		ChassisType     string
		KernelVersion   string
		FirmwareType    string
		FirmwareVendor  string
		FirmwareVersion string
		TPMVersion      string
		OSInformation   interface{}
		CPUInfoDetailed interface{}
		RAMs            interface{}
		Disks           interface{}
		NetworkAdapters interface{}
		LocalUsers      interface{}
		UserIdentity    interface{}
		SecurityInfo    interface{}
		GPUs            interface{}
		Displays        interface{}
		AudioDevices    interface{}
		Printers        interface{}
		Peripherals     interface{}
		MDM             interface{}
		Board           interface{}
		Batteries       interface{}
	}{
		Hostname:        s.Hostname,
		SerialNumber:    s.SerialNumber,
		SerialSource:    s.SerialSource,
		AssetTag:        s.AssetTag,
		HardwareModel:   s.HardwareModel,
		MACAddress:      s.MACAddress,
		FQDN:            s.FQDN,
		ChassisType:     s.ChassisType,
		KernelVersion:   s.KernelVersion,
		FirmwareType:    s.FirmwareType,
		FirmwareVendor:  s.FirmwareVendor,
		FirmwareVersion: s.FirmwareVersion,
		TPMVersion:      s.TPMVersion,
		OSInformation:   s.OSInformation,
		CPUInfoDetailed: s.CPUInfoDetailed,
		RAMs:            s.RAMs,
		Disks:           s.Disks,
		NetworkAdapters: s.NetworkAdapters,
		LocalUsers:      s.LocalUsers,
		UserIdentity:    s.UserIdentity,
		SecurityInfo:    stableSecurityInfo(s.SecurityInfo),
		GPUs:            s.GPUs,
		Displays:        s.Displays,
		AudioDevices:    s.AudioDevices,
		Printers:        s.Printers,
		Peripherals:     s.Peripherals,
		MDM:             stableMDM(s.MDM),
		Board:           s.Board,
		Batteries:       s.Batteries,
	}
	data, _ := json.Marshal(fp)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// stableSecurityInfo returns sec without the clock offset, which differs on
// every reading and would otherwise force an upload each cycle. The original
// is not modified.
func stableSecurityInfo(sec shared.SecurityInfo) shared.SecurityInfo {
	if sec.TimeSync != nil && sec.TimeSync.OffsetMS != nil {
		ts := *sec.TimeSync
		ts.OffsetMS = nil
		sec.TimeSync = &ts
	}
	return sec
}

// InitialRun says how the scheduler runs a task once at start (#673, #674).
type InitialRun int

const (
	// InitialRunQueued (the default) runs the task in the startup queue, one
	// task after another in registration order (dependencies first).
	InitialRunQueued InitialRun = iota
	// InitialRunFirst runs the task at once, in parallel with the other
	// InitialRunFirst tasks, before the startup queue. For the inventory
	// uploads, so the console sees a device as soon as it starts. A task with
	// Dependencies runs queued instead, after its dependencies.
	InitialRunFirst
	// InitialRunSkip gives the task no startup run: it first runs on its
	// first periodic tick.
	InitialRunSkip
)

// firstGroupWait caps how long the startup queue waits for the
// InitialRunFirst tasks, so a hung collector can't hold back the rest. A var
// so tests can shorten it.
var firstGroupWait = 2 * time.Minute

// Task represents a scheduled task with dependencies
type Task struct {
	Name         string
	Interval     time.Duration
	Dependencies []string
	Handler      TaskHandler
	Running      atomic.Bool
	Enabled      bool
	// InitialRun says how the task runs once at start; the zero value queues it.
	InitialRun InitialRun

	// lastRun is the completion time of the most recent run as Unix nanoseconds
	// (0 = never run). It is written by task goroutines and read by
	// GetTaskStatus and dependency checks on other goroutines, so it is atomic
	// like Running. Use LastRun to read it.
	lastRun atomic.Int64

	// consecutiveFailures counts back-to-back handler failures; it resets to 0 on
	// the first success. alerted gates emergency logging so a sustained outage
	// emits exactly one alert (and one recovery line), not one per tick. Both are
	// atomic because the counter carries across the initial-run goroutine and the
	// per-tick goroutines (which never overlap for one task, see runTaskHandler).
	consecutiveFailures atomic.Int32
	alerted             atomic.Bool
}

// LastRun returns when the task last finished running (successfully or not),
// or the zero time if it has never run. Safe for concurrent use.
func (t *Task) LastRun() time.Time {
	ns := t.lastRun.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// recordRun stores ts as the task's last run time. The zero time clears it.
func (t *Task) recordRun(ts time.Time) {
	if ts.IsZero() {
		t.lastRun.Store(0)
		return
	}
	t.lastRun.Store(ts.UnixNano())
}

// TaskHandler defines the interface for task execution
type TaskHandler func(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error

// Scheduler manages centralized task execution with dependencies
type Scheduler struct {
	tasks map[string]*Task
	// registered lists task names in AddTask order. The startup order is built
	// from it, not from the tasks map, whose iteration order is random.
	registered []string
	taskOrder  []string // Execution order based on dependencies
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	mu         sync.RWMutex
	running    atomic.Bool
	// started is set (under mu) by the first Start and never cleared. Once set,
	// tasks and taskOrder are frozen: the scheduler goroutines read them without
	// the lock, so AddTask rejects further additions.
	started bool
	// pendingIntervals holds interval changes made by SetInterval after
	// Start (guarded by mu); the periodic loop applies them on its next
	// heartbeat, so tickers are only touched by that goroutine.
	pendingIntervals map[string]time.Duration
}

// SetInterval changes how often task name runs (#466: the server sets the
// software and services sync intervals at runtime). Before Start it sets the
// interval directly; afterwards the running loop resets the task's ticker
// within a second. The startup jitter is not applied again.
func (s *Scheduler) SetInterval(name string, d time.Duration) error {
	if d <= 0 {
		return fmt.Errorf("task %s: interval must be positive, got %v", name, d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[name]
	if !ok {
		return fmt.Errorf("task %s not found", name)
	}
	if !s.started {
		task.Interval = d
		return nil
	}
	if s.pendingIntervals == nil {
		s.pendingIntervals = make(map[string]time.Duration)
	}
	s.pendingIntervals[name] = d
	return nil
}

// applyPendingIntervals applies SetInterval changes to the running tickers.
// Called only from runPeriodicTasks, the tickers' owner. A retimed task's
// startup jitter (drawn from the old interval) is dropped: agents receive a
// change at different polls, which spreads them already.
func (s *Scheduler) applyPendingIntervals(tickers map[string]*time.Ticker, startAfter map[string]time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, d := range s.pendingIntervals {
		task := s.tasks[name]
		if task.Interval == d {
			continue
		}
		log.Printf("Task %s interval changed %v -> %v", name, task.Interval, d)
		task.Interval = d
		delete(startAfter, name)
		if t, ok := tickers[name]; ok {
			t.Reset(d)
		} else if task.Enabled {
			tickers[name] = time.NewTicker(d)
		}
	}
	s.pendingIntervals = nil
}

// NewScheduler creates a new task scheduler
func NewScheduler() *Scheduler {
	return &Scheduler{
		tasks:     make(map[string]*Task),
		taskOrder: []string{},
	}
}

// AddTask adds a task to the scheduler. Tasks must be added before Start; once
// the scheduler has been started (even if later stopped) AddTask returns an
// error, because the running goroutines read the task set without locking.
func (s *Scheduler) AddTask(task *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return fmt.Errorf("cannot add task %s: scheduler already started", task.Name)
	}

	if _, exists := s.tasks[task.Name]; exists {
		return fmt.Errorf("task %s already exists", task.Name)
	}

	s.tasks[task.Name] = task
	s.registered = append(s.registered, task.Name)

	// Recalculate task order based on dependencies
	if err := s.calculateTaskOrder(); err != nil {
		delete(s.tasks, task.Name)
		s.registered = s.registered[:len(s.registered)-1]
		return err
	}

	return nil
}

// calculateTaskOrder determines the startup order: registration order, with
// each task's dependencies moved ahead of it. The same on every start.
func (s *Scheduler) calculateTaskOrder() error {
	visited := make(map[string]bool)
	visiting := make(map[string]bool)
	order := []string{}

	var visit func(name string) error
	visit = func(name string) error {
		if visiting[name] {
			return fmt.Errorf("circular dependency detected involving task %s", name)
		}
		if visited[name] {
			return nil
		}

		visiting[name] = true
		task, exists := s.tasks[name]
		if !exists {
			return fmt.Errorf("task %s not found", name)
		}

		for _, dep := range task.Dependencies {
			if _, depExists := s.tasks[dep]; !depExists {
				return fmt.Errorf("dependency task %s not found for task %s", dep, name)
			}
			if err := visit(dep); err != nil {
				return err
			}
		}

		visiting[name] = false
		visited[name] = true
		order = append(order, name)
		return nil
	}

	for _, name := range s.orderedNames() {
		if !visited[name] {
			if err := visit(name); err != nil {
				return err
			}
		}
	}

	s.taskOrder = order
	return nil
}

// orderedNames returns the task names in registration order, followed by any
// task put in the map without AddTask (tests do), sorted by name.
func (s *Scheduler) orderedNames() []string {
	names := make([]string, 0, len(s.tasks))
	seen := make(map[string]bool, len(s.tasks))
	for _, name := range s.registered {
		if _, ok := s.tasks[name]; ok && !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	var rest []string
	for name := range s.tasks {
		if !seen[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	return append(names, rest...)
}

// Start begins the scheduler execution
func (s *Scheduler) Start(cfg *config.Config, authSvc *authsvc.Service) error {
	if !s.running.CompareAndSwap(false, true) {
		return fmt.Errorf("scheduler is already running")
	}

	// Freeze the task set. Taking mu here orders every prior AddTask before the
	// goroutines below, which then read tasks/taskOrder without the lock.
	s.mu.Lock()
	s.started = true
	numTasks := len(s.tasks)
	s.mu.Unlock()

	log.Printf("Starting task scheduler with %d tasks", numTasks)

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel

	// Run initial tasks in dependency order
	s.runInitialTasks(ctx, cfg, authSvc)

	// Start periodic execution
	s.wg.Add(1)
	go s.runPeriodicTasks(ctx, cfg, authSvc)

	return nil
}

// runTaskHandler invokes a task handler with panic recovery. A panic in a
// collector or handler (e.g. a nil dereference or a type-assertion bug) would
// otherwise unwind through the task goroutine and crash the entire agent. Here
// it is logged and converted to an error so the one task fails while the rest of
// the agent keeps running.
func runTaskHandler(ctx context.Context, name string, h TaskHandler, cfg *config.Config, authSvc *authsvc.Service) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Task %s panicked (recovered): %v", sanitize.ForLog(name), r)
			err = fmt.Errorf("task %s panicked: %v", name, r)
		}
	}()
	return h(ctx, cfg, authSvc)
}

// taskFailureThreshold is how many back-to-back failures a task must hit before
// it is treated as an emergency. A single failure is routine (a network blip);
// this many in a row across the task's interval signals a real, sustained outage
// — e.g. updates that keep failing or a sync that can't reach the backend.
const taskFailureThreshold = 3

// observeTaskResult updates a task's consecutive-failure counter and records an
// emergency the first time a task crosses the threshold, plus a single recovery
// line the first time it succeeds again. Called from both the initial and the
// periodic run paths; those never run a given task concurrently, so the atomic
// counter simply carries across the boundary.
func observeTaskResult(t *Task, err error) {
	if err != nil {
		n := t.consecutiveFailures.Add(1)
		if n >= taskFailureThreshold && t.alerted.CompareAndSwap(false, true) {
			emergencylog.Record("sync", "task %s failed %d consecutive times: %v", t.Name, n, err)
		}
		return
	}
	t.consecutiveFailures.Store(0)
	if t.alerted.CompareAndSwap(true, false) {
		emergencylog.Record("sync", "task %s recovered after repeated failures", t.Name)
	}
}

// runsFirst reports whether t's startup run belongs to the parallel group
// that runs before the startup queue.
func runsFirst(t *Task) bool {
	return t.InitialRun == InitialRunFirst && len(t.Dependencies) == 0
}

// runInitialTasks runs every enabled task once at start, in the background so
// Scheduler.Start returns at once:
//
//  1. The InitialRunFirst tasks (the inventory uploads) start together, each
//     in its own goroutine.
//  2. The startup queue waits for them, at most firstGroupWait, then runs the
//     remaining tasks one after another in taskOrder.
//
// InitialRunSkip tasks get no startup run. If a task fails its LastRun is
// still recorded so dependent tasks are not permanently blocked by a one-off
// failure.
func (s *Scheduler) runInitialTasks(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) {
	var first sync.WaitGroup
	for _, taskName := range s.taskOrder {
		task := s.tasks[taskName]
		if !runsFirst(task) || !task.Enabled {
			continue
		}
		first.Add(1)
		s.wg.Add(1)
		go func(name string, t *Task) {
			defer s.wg.Done()
			defer first.Done()
			s.runInitialTask(ctx, cfg, authSvc, name, t)
		}(taskName, task)
	}
	firstDone := make(chan struct{})
	go func() {
		first.Wait()
		close(firstDone)
	}()

	wait := firstGroupWait // read before the goroutine; tests swap it
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-firstDone:
		case <-timer.C:
			log.Printf("Startup: inventory tasks still running after %v; starting the other tasks", wait)
		}

		log.Printf("Running initial tasks in dependency order")
		for _, taskName := range s.taskOrder {
			select {
			case <-ctx.Done():
				return
			default:
			}
			task := s.tasks[taskName]
			switch {
			case runsFirst(task):
				continue // started above
			case task.InitialRun == InitialRunSkip:
				log.Printf("Task %s has no startup run; it first runs on its first periodic tick", taskName)
				continue
			}
			s.runInitialTask(ctx, cfg, authSvc, taskName, task)
		}
	}()
}

// runInitialTask runs one task's startup run, unless it is disabled or
// already running.
func (s *Scheduler) runInitialTask(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service, taskName string, task *Task) {
	if !task.Enabled {
		log.Printf("Task %s is disabled, skipping initial run", taskName)
		return
	}
	if !task.Running.CompareAndSwap(false, true) {
		log.Printf("Task %s is already running, skipping initial run", taskName)
		return
	}

	log.Printf("Running initial task: %s", taskName)
	err := runTaskHandler(ctx, taskName, task.Handler, cfg, authSvc)
	if err != nil {
		log.Printf("Initial task %s failed: %v", taskName, err)
	} else {
		log.Printf("Initial task %s completed successfully", taskName)
	}
	observeTaskResult(task, err)
	// Always record LastRun so dependent tasks are not permanently
	// blocked by a failure in this dependency.
	task.recordRun(time.Now())
	task.Running.Store(false)
}

// setupPeriodicTickers starts one ticker per enabled task with a positive
// interval, and computes startAfter: the earliest time each task's first
// periodic tick should fire. A random jitter of [0, interval) is added so
// that agents restarted at the same moment (e.g. a fleet-wide deploy) don't
// all fire in lockstep forever. token-refresh is excluded from jitter: it
// must stay eager and fire on every tick.
func (s *Scheduler) setupPeriodicTickers() (tickers map[string]*time.Ticker, startAfter map[string]time.Time) {
	tickers = make(map[string]*time.Ticker)
	startAfter = make(map[string]time.Time)
	now := time.Now()
	for name, task := range s.tasks {
		if !task.Enabled || task.Interval <= 0 {
			continue
		}
		tickers[name] = time.NewTicker(task.Interval)
		log.Printf("Started ticker for task %s with interval %v", name, task.Interval)
		if name != "token-refresh" {
			jitter := time.Duration(cryptoInt63n(int64(task.Interval)))
			startAfter[name] = now.Add(jitter)
			log.Printf("Task %s first periodic tick delayed by %v", name, jitter.Round(time.Second))
		}
	}
	return tickers, startAfter
}

// executePeriodicTask runs one periodic tick of task t in its own goroutine,
// guarded by the task's own trylock so a slow-running handler never overlaps
// with itself.
func (s *Scheduler) executePeriodicTask(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service, t *Task, taskName string) {
	defer s.wg.Done()

	if !t.Running.CompareAndSwap(false, true) {
		log.Printf("Task %s is already running, skipping this tick", taskName)
		return
	}
	defer t.Running.Store(false)

	log.Printf("Running periodic task: %s", taskName)
	err := runTaskHandler(ctx, taskName, t.Handler, cfg, authSvc)
	if err != nil {
		log.Printf("Periodic task %s failed: %v", taskName, err)
	} else {
		log.Printf("Periodic task %s completed successfully", taskName)
	}
	observeTaskResult(t, err)
	// Always update LastRun so dependent tasks are not permanently blocked by
	// a one-off failure.
	t.recordRun(time.Now())
}

// maybeDispatchTask fires task `name` if its ticker ticked this heartbeat,
// its startup jitter has elapsed, it's still enabled, and its dependencies
// are satisfied. Skips silently (logging where relevant) otherwise.
func (s *Scheduler) maybeDispatchTask(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service, name string, ticker *time.Ticker, startAfter map[string]time.Time) {
	select {
	case <-ticker.C:
	default:
		return
	}

	// Suppress this tick until the per-task startup jitter has elapsed.
	if sa, ok := startAfter[name]; ok && time.Now().Before(sa) {
		return
	}
	task := s.tasks[name]
	if !task.Enabled {
		return
	}
	if !s.checkDependencies(task) {
		log.Printf("Task %s dependencies not met, skipping this run", name)
		return
	}

	s.wg.Add(1)
	go s.executePeriodicTask(ctx, cfg, authSvc, task, name)
}

// runPeriodicTasks handles periodic execution of enabled tasks.
// A 1-second heartbeat ticker gates the inner loop so the goroutine blocks
// instead of busy-spinning with a short sleep.
func (s *Scheduler) runPeriodicTasks(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) {
	defer s.wg.Done()

	tickers, startAfter := s.setupPeriodicTickers()
	defer func() {
		for _, ticker := range tickers {
			ticker.Stop()
		}
	}()

	heartbeat := time.NewTicker(time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("Scheduler stopping, shutting down all tasks")
			return
		case <-heartbeat.C:
			s.applyPendingIntervals(tickers, startAfter)
			for name, ticker := range tickers {
				s.maybeDispatchTask(ctx, cfg, authSvc, name, ticker, startAfter)
			}
		}
	}
}

// checkDependencies verifies that all dependencies have run successfully
func (s *Scheduler) checkDependencies(task *Task) bool {
	for _, depName := range task.Dependencies {
		depTask, exists := s.tasks[depName]
		if !exists {
			log.Printf("Dependency task %s not found for task %s", depName, task.Name)
			return false
		}

		// Check if dependency has run at least once
		if depTask.LastRun().IsZero() {
			log.Printf("Dependency task %s has not run yet for task %s", depName, task.Name)
			return false
		}
	}
	return true
}

// Stop gracefully shuts down the scheduler
func (s *Scheduler) Stop() {
	if !s.running.CompareAndSwap(true, false) {
		return // Already stopped
	}

	log.Printf("Stopping task scheduler...")

	// Cancel context to stop all running tasks
	s.cancel()

	// Wait for all tasks to complete
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		log.Printf("All tasks stopped gracefully")
	case <-time.After(30 * time.Second):
		log.Printf("Warning: Some tasks did not stop within 30 seconds")
	}
}

// GetTaskStatus returns the current status of all tasks
func (s *Scheduler) GetTaskStatus() map[string]TaskStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	status := make(map[string]TaskStatus)
	for name, task := range s.tasks {
		status[name] = TaskStatus{
			Name:     name,
			Enabled:  task.Enabled,
			Running:  task.Running.Load(),
			LastRun:  task.LastRun(),
			Interval: task.Interval,
		}
	}
	return status
}

// TaskStatus represents the current status of a task
type TaskStatus struct {
	Name     string
	Enabled  bool
	Running  bool
	LastRun  time.Time
	Interval time.Duration
}

// CreateDefaultTasks returns the default scheduled tasks.
//
// Intervals are left at their zero values here; configureScheduledTasks in
// MainIntegration replaces them from config.json before the tasks are
// registered with the scheduler.
//
// Tasks have no inter-dependencies: each one is self-sufficient and can
// fail independently without blocking the others.
//
// Audit-log collection is managed by MainIntegration as a long-lived
// service and is NOT included here.
func CreateDefaultTasks() []*Task {
	return []*Task{
		{
			// Proactively refresh the JWT well before it expires. Without this,
			// the access token (typically ~1h) lapsed silently after startup and
			// every reporting path stopped while the process still looked healthy.
			Name:         "token-refresh",
			Interval:     time.Minute,
			Dependencies: []string{},
			Handler:      handleTokenRefresh,
			Enabled:      true,
		},
		{
			Name:         "auto-update",
			Interval:     1 * time.Hour, // overridden from config.AutoUpdateInterval
			Dependencies: []string{},
			Handler:      handleAutoUpdate,
			Enabled:      true,
			// No startup run (#674): MainIntegration's startup update check
			// already checks at start, and this handler's 0-5 min jitter
			// would hold back every task queued behind it.
			InitialRun: InitialRunSkip,
		},
		{
			Name:         "agent-info-update",
			Interval:     time.Hour, // overridden from config.AgentInfoUpdateInterval
			Dependencies: []string{},
			Handler:      handleAgentInfoUpdate,
			Enabled:      true,
			InitialRun:   InitialRunFirst, // #673: inventory goes out first
		},
		{
			Name:         "software-sync",
			Interval:     5 * time.Minute, // overridden from config.UpdateInterval
			Dependencies: []string{},
			Handler:      handleSoftwareSync,
			Enabled:      true,
		},
	}
}

// Task handlers

// tokenRefreshSkew is how far before expiry the access token is proactively
// refreshed. With a ~1h Supabase token this leaves comfortable margin.
const tokenRefreshSkew = 5 * time.Minute

func handleTokenRefresh(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
	if authSvc == nil {
		return nil
	}
	if !authsvc.ShouldRefresh(cfg.GetAccessToken(), tokenRefreshSkew) {
		return nil
	}
	if authSvc.NeedsReprovision() {
		// agent-login has rejected the stored credentials; there is nothing this
		// task can do until an operator re-provisions the agent. Stay quiet rather
		// than logging a guaranteed-to-fail attempt every minute.
		return nil
	}
	log.Printf("Scheduler: access token at/near expiry, recovering session")
	// Recover (refresh→agent-login) is breaker-gated: while the breaker is open it
	// returns immediately without a network call, throttling repeated failures to
	// the breaker's reset cadence instead of every tick.
	return authSvc.Recover(ctx, cfg)
}

func handleAutoUpdate(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
	// Jitter: spread checks across up to 5 minutes to avoid thundering herd
	// when many agents start simultaneously.
	jitter := time.Duration(cryptoIntn(5*60)) * time.Second
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(jitter):
	}
	log.Printf("Running auto-update check")
	return updater.CheckAndApplyWithRetry(ctx, cfg)
}

// collectTimeout caps the entire agent-info-update cycle (osinfo + RPC).
// osinfo.Collect is synchronous and has no context parameter; without this
// bound, a hung gopsutil call would leave task.Running=true indefinitely and
// silently block every subsequent periodic tick.
const collectTimeout = 90 * time.Second

func handleAgentInfoUpdate(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
	// Sample on every tick, including ones that skip the upload, so the
	// window covers all the time since the last successful upload.
	samplePowerWindow(time.Now())

	if authSvc != nil && !authSvc.Healthy() {
		// Session is unrecoverable right now (breaker open or credentials rejected).
		// Skip the upload instead of firing a request that is guaranteed to 401 —
		// the token-refresh task is what re-establishes auth.
		log.Printf("Scheduler: auth degraded, skipping agent-info-update until session recovers")
		return nil
	}

	log.Printf("Running agent info update")

	tctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()

	type result struct{ info *shared.SystemInfo }
	ch := make(chan result, 1)
	go func() { ch <- result{osinfo.CollectFor(cfg)} }()

	var sysInfo *shared.SystemInfo
	select {
	case <-tctx.Done():
		return fmt.Errorf("osinfo.Collect timed out after %v", collectTimeout)
	case r := <-ch:
		sysInfo = r.info
	}

	if sysInfo == nil {
		// osinfo.Collect returns nil when host.Info() fails. Skip this cycle
		// rather than dereferencing nil downstream (which panicked the task
		// goroutine and, with no recover, killed the whole agent).
		return fmt.Errorf("system info collection returned no data; skipping this cycle")
	}

	hash := sysInfoFingerprint(sysInfo)
	agentInfoMu.Lock()
	skipSend := hash == agentLastHash && time.Now().Before(agentLastForce.Add(agentInfoForceResend))
	agentInfoMu.Unlock()
	if skipSend {
		log.Printf("Scheduler: agent info unchanged, skipping upload this cycle")
		return nil
	}

	// Not part of the fingerprint: the hourly forced resend already
	// carries each window, so this adds no uploads.
	telemetry, powerMark := powerWindow.Snapshot(cfg.GetAgentInfoUpdateInterval())
	sysInfo.PowerTelemetry = telemetry

	agentSvc := agentsvc.NewAgentService()
	// Report a payload the server rejects (4xx) as an error: it must not
	// count as the successful upload the update health check waits for.
	sctx := rpcutil.ReportDroppedPayloads(tctx)
	var sendErr error
	if authSvc == nil {
		sendErr = agentSvc.UpdateAgentInfo(sctx, cfg, sysInfo)
	} else {
		// On a 401 mid-run, recover the session (refresh→login) and retry once.
		sendErr = authSvc.DoWithAuthRetry(sctx, cfg, func() error {
			return agentSvc.UpdateAgentInfo(sctx, cfg, sysInfo)
		})
	}
	if err := afterAgentInfoSend(cfg, sendErr); err != nil {
		return err
	}

	powerWindow.Commit(powerMark)
	agentInfoMu.Lock()
	agentLastHash = hash
	agentLastForce = time.Now()
	agentInfoMu.Unlock()
	return nil
}

// confirmHealthyFn is updater.ConfirmHealthy, swapped in tests.
var confirmHealthyFn = updater.ConfirmHealthy

// retireImportsFn deletes the imported config.json and the old Windows data
// folder once the agent is healthy (#636); swapped in tests.
var retireImportsFn = func(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	return cfg.RetireImports(updater.PendingIn)
}

// afterAgentInfoSend handles the agent-info upload's result. Accepted: the
// agent is signed in and an inventory RPC succeeded, so a fresh self-update
// is healthy and its backup can go (#503). Rejected by the server (4xx): it
// is dropped as before (nil, so it isn't resent every tick until the next
// change or forced resend) but proves nothing about the update. Any other
// error is returned.
func afterAgentInfoSend(cfg *config.Config, sendErr error) error {
	switch {
	case sendErr == nil:
		startup.Uploaded(startup.KindAgentInfo, false)
		confirmHealthyFn(cfg)
		// After the update is confirmed: a rollback still finds the
		// previous version's config until then. A failure is retried on
		// the next accepted upload.
		if err := retireImportsFn(cfg); err != nil {
			log.Printf("Scheduler: retiring the imported config: %v", err)
		}
		return nil
	case errors.Is(sendErr, rpcutil.ErrPayloadDropped):
		log.Printf("Scheduler: the server rejected the agent info; it doesn't count for the update health check")
		return nil
	default:
		return sendErr
	}
}

func handleSoftwareSync(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
	if !cfg.SoftwareSyncEnabled {
		log.Printf("Software sync is disabled")
		return nil
	}

	if authSvc != nil && !authSvc.Healthy() {
		log.Printf("Scheduler: auth degraded, skipping software-sync until session recovers")
		return nil
	}

	log.Printf("Running software sync")

	svc := swsvc.NewSoftwareService()
	svc.SetSupabaseURL(cfg.SupabaseURL)

	freshList := svc.GetSoftwareList()
	if len(freshList) == 0 {
		log.Printf("[software] no software found this cycle; skipping upload")
		return nil
	}

	log.Printf("Software sync: %s items collected", sanitize.ForLog(fmt.Sprintf("%d", len(freshList))))

	var skipped bool
	sendSoftware := func() error {
		var err error
		skipped, err = svc.SendByRPCIfChanged(ctx, cfg.DeviceID, freshList, cfg)
		return err
	}
	if authSvc != nil {
		sendSoftware = func() error {
			return authSvc.DoWithAuthRetry(ctx, cfg, func() error {
				var err error
				skipped, err = svc.SendByRPCIfChanged(ctx, cfg.DeviceID, freshList, cfg)
				return err
			})
		}
	}
	if err := sendSoftware(); err != nil {
		return err
	}
	startup.Uploaded(startup.KindSoftware, skipped)
	return nil
}

// cryptoInt63n returns a non-negative random int64 in [0, n) using crypto/rand.
// Falls back to n/2 if the system entropy source is unavailable, which is a
// safe degradation for startup-jitter purposes.
func cryptoInt63n(n int64) int64 {
	if n <= 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return n / 2
	}
	return int64(binary.BigEndian.Uint64(buf[:])>>1) % n
}

// cryptoIntn returns a non-negative random int in [0, n) using crypto/rand.
// Falls back to n/2 if the system entropy source is unavailable, which is a
// safe degradation for thundering-herd jitter.
func cryptoIntn(n int) int {
	if n <= 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return n / 2
	}
	return int(binary.BigEndian.Uint64(buf[:])>>1) % n
}
