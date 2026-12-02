package task

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/osinfo/system"
	"sentinelgo/internal/sanitize"
	"sentinelgo/internal/taskstore"
)

// pendingCheckRetry is how long the pending-task check stays off after the
// server showed it doesn't have it, so a server upgrade is picked up without
// an agent restart.
const pendingCheckRetry = time.Hour

// TokenRefresher is the interface for refreshing authentication tokens.
type TokenRefresher interface {
	RefreshToken(ctx context.Context) (string, error)
}

// TaskManager handles integrated task polling and execution.
type TaskManager struct {
	cfg           *config.Config
	pollingSvc    *TaskPollingService
	executorSvc   *TaskExecutorService
	dbPath        string
	lastTaskCount int
	runningTasks  map[string]bool

	// pendingCheckOffUntil: no pending-task checks before this time (the
	// server has no agent_has_pending_tasks).
	pendingCheckOffUntil time.Time

	// closeOnce makes Close idempotent: Run closes on ctx cancellation and the
	// owner (MainIntegration.Stop) closes again after joining Run.
	closeOnce sync.Once
	closeErr  error

	// reschedule wakes the task loop to re-read the polling interval after
	// the server changed it (#466). Buffered (1); nil in bare test literals.
	reschedule chan struct{}

	// afterPoll runs after each successful poll, before execution: the
	// consent runner asks the owner about requests waiting for them (#581).
	afterPoll func(ctx context.Context)
}

// SetAfterPoll sets fn to run after each successful poll. Set it before Run.
func (tm *TaskManager) SetAfterPoll(fn func(ctx context.Context)) {
	tm.afterPoll = fn
}

// Reschedule makes the running task loop pick up a changed
// task_polling_interval now instead of at its next tick. It never blocks.
func (tm *TaskManager) Reschedule() {
	if tm == nil || tm.reschedule == nil {
		return
	}
	select {
	case tm.reschedule <- struct{}{}:
	default:
	}
}

// NewTaskManager creates a new integrated task manager.
func NewTaskManager(cfg *config.Config) (*TaskManager, error) {
	var dbPath string
	if cfg.TaskDBPath != "" {
		dbPath = cfg.TaskDBPath
	} else {
		configDir := system.GetConfigDir()
		if err := os.MkdirAll(configDir, 0750); err != nil {
			return nil, fmt.Errorf("failed to create task storage directory %s: %w", configDir, err)
		}
		dbPath = fmt.Sprintf("%s/tasks.sqlite", configDir)
	}
	log.Printf("TaskManager: Using database path: %s", dbPath)

	pollingSvc, err := NewTaskPollingService(cfg, dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to create task polling service: %w", err)
	}

	executorSvc := NewTaskExecutorService(cfg, pollingSvc)

	return &TaskManager{
		cfg:          cfg,
		pollingSvc:   pollingSvc,
		executorSvc:  executorSvc,
		dbPath:       dbPath,
		runningTasks: make(map[string]bool),
		reschedule:   make(chan struct{}, 1),
	}, nil
}

// SetTokenRefresher sets the token refresher for the polling service.
func (tm *TaskManager) SetTokenRefresher(refresher TokenRefresher) {
	if tm.pollingSvc != nil {
		tm.pollingSvc.SetTokenRefresher(refresher)
	}
}

// NewTaskManagerWithPollingService creates a TaskManager with an existing polling
// service. Intended for use in tests to inject a mock-backed polling service.
func NewTaskManagerWithPollingService(cfg *config.Config, pollingSvc *TaskPollingService) *TaskManager {
	return &TaskManager{
		cfg:          cfg,
		pollingSvc:   pollingSvc,
		executorSvc:  NewTaskExecutorService(cfg, pollingSvc),
		dbPath:       cfg.TaskDBPath,
		runningTasks: make(map[string]bool),
		reschedule:   make(chan struct{}, 1),
	}
}

// Run starts the integrated task polling and execution service.
func (tm *TaskManager) Run(ctx context.Context) error {
	log.Printf("TaskManager: Starting integrated task service")
	log.Printf("TaskManager: Task polling enabled: %v", tm.cfg.EnableTaskPolling)
	log.Printf("TaskManager: Polling interval: %v", tm.cfg.GetTaskPollingInterval())
	log.Printf("TaskManager: Execution interval: %v", time.Duration(tm.cfg.TaskExecutionInterval))

	if tm.cfg.EnableTaskPolling {
		tm.runSequentialTaskLoop(ctx)
	}

	<-ctx.Done()
	return tm.Close()
}

func (tm *TaskManager) runSequentialTaskLoop(ctx context.Context) {
	// The effective interval: the server's task_polling_interval when it sent
	// one (#466), else config.json's, else 5m.
	pollingInterval := tm.cfg.GetTaskPollingInterval()

	executionInterval := time.Duration(tm.cfg.TaskExecutionInterval)
	if executionInterval <= 0 {
		executionInterval = 30 * time.Second
		log.Printf("TaskManager: Using default execution interval: %v", executionInterval)
	}

	mainInterval := pollingInterval
	log.Printf("TaskManager: Starting sequential task loop with interval: %v", mainInterval)

	go tm.executorSvc.RunWatchdog(ctx)

	log.Printf("TaskManager: Initial polling...")
	tm.pollTasks(ctx)

	log.Printf("TaskManager: Initial execution...")
	tm.executeTasks(ctx)

	ticker := time.NewTicker(mainInterval)
	defer ticker.Stop()

	// Between full polls, ask cheaply whether a task is queued and fetch it
	// at once, so a queued task (e.g. DLP "Push now") arrives within a minute
	// instead of at the next poll (sentinel-ops#472).
	// The check ticker always runs; a tick is skipped while the check
	// interval is not below the polling interval, which the server may change.
	checkInterval := tm.cfg.GetTaskCheckInterval()
	check := time.NewTicker(checkInterval)
	defer check.Stop()
	checkC := check.C
	if checkInterval < mainInterval {
		log.Printf("TaskManager: Checking for queued tasks every %v", checkInterval)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-tm.reschedule:
			if next := tm.cfg.GetTaskPollingInterval(); next != mainInterval {
				log.Printf("TaskManager: polling interval changed %v -> %v", mainInterval, next)
				mainInterval = next
				ticker.Reset(mainInterval)
			}
		case <-ticker.C:
			log.Printf("TaskManager: Polling for tasks...")
			tm.pollTasks(ctx)

			log.Printf("TaskManager: Executing tasks...")
			tm.executeTasks(ctx)
		case <-checkC:
			if checkInterval >= mainInterval {
				continue
			}
			if tm.tasksPending(ctx, time.Now()) {
				log.Printf("TaskManager: A task is queued; polling now")
				tm.pollTasks(ctx)
				tm.executeTasks(ctx)
			}
		}
	}
}

// tasksPending asks the server whether a task is queued for this agent. A
// server without the check turns it off for pendingCheckRetry; other errors
// are logged and the next check tries again.
func (tm *TaskManager) tasksPending(ctx context.Context, now time.Time) bool {
	if now.Before(tm.pendingCheckOffUntil) {
		return false
	}
	pending, err := tm.pollingSvc.HasPendingTasks(ctx)
	if errors.Is(err, taskstore.ErrNoPendingCheck) {
		tm.pendingCheckOffUntil = now.Add(pendingCheckRetry)
		log.Printf("TaskManager: server can't report queued tasks; tasks arrive at the regular poll (checking again in %v)", pendingCheckRetry)
		return false
	}
	if err != nil {
		log.Printf("TaskManager: queued-task check failed: %v", sanitize.ForLog(err.Error()))
		return false
	}
	return pending
}

func (tm *TaskManager) pollTasks(ctx context.Context) {
	log.Printf("TaskManager: Polling for tasks...")

	if err := tm.pollingSvc.PollAndStoreTasks(ctx); err != nil {
		log.Printf("TaskManager: Error polling tasks: %v", sanitize.ForLog(err.Error()))
		return
	}
	if tm.afterPoll != nil {
		tm.afterPoll(ctx)
	}

	tasks, err := tm.pollingSvc.GetLocalTasks()
	if err != nil {
		log.Printf("TaskManager: Error getting local tasks: %v", err)
		return
	}

	currentTaskCount := len(tasks)
	if currentTaskCount > tm.lastTaskCount {
		log.Printf("TaskManager: New tasks detected! (%d -> %d)", tm.lastTaskCount, currentTaskCount)
		tm.lastTaskCount = currentTaskCount
	} else {
		log.Printf("TaskManager: No new tasks found (%d total)", currentTaskCount)
	}
}

func (tm *TaskManager) executeTasks(ctx context.Context) {
	log.Printf("TaskManager: Executing pending tasks...")
	tm.executorSvc.ExecutePendingTasks(ctx)
}

// Close closes the task manager and its services. It is idempotent and safe
// for concurrent use: only the first call closes the underlying store, and
// every call returns that first call's result.
func (tm *TaskManager) Close() error {
	tm.closeOnce.Do(func() {
		log.Printf("TaskManager: Closing integrated task service")
		if tm.pollingSvc != nil {
			if err := tm.pollingSvc.Close(); err != nil {
				log.Printf("TaskManager: Error closing polling service: %v", err)
				tm.closeErr = err
			}
		}
	})
	return tm.closeErr
}
