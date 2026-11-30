package native

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"sync"
	"time"

	"sentinelgo/internal/agentuninstall"
	"sentinelgo/internal/config"
	"sentinelgo/internal/taskstore"
	"sentinelgo/internal/uninstallprotect"
)

// AgentUninstallSlug is the native command the console's Uninstall agent
// queues (#578, contract: Compliance-OS#1247).
const AgentUninstallSlug = "agent-uninstall"

// AgentUninstallHooks are the server calls agent-uninstall makes. The
// service installs them, with its Supabase client and 401 recovery.
type AgentUninstallHooks struct {
	// Grant returns the uninstall token for the task, "" with protection
	// off (agent_get_uninstall_grant).
	Grant func(ctx context.Context, taskID string) (string, error)
	// SyncProtection syncs uninstall_protection.json now; nil where the
	// agent doesn't sync it (macOS, Linux).
	SyncProtection func(ctx context.Context) error
	// Report is agent_report_uninstall, after the task's result.
	Report func(ctx context.Context, r agentuninstall.Report) error
}

var (
	agentUninstallMu    sync.RWMutex
	agentUninstallHooks *AgentUninstallHooks
)

// SetAgentUninstall installs (or with nil removes) the hooks agent-uninstall
// calls.
func SetAgentUninstall(h *AgentUninstallHooks) {
	agentUninstallMu.Lock()
	defer agentUninstallMu.Unlock()
	agentUninstallHooks = h
}

// Replaced in tests: finding the install, starting the uninstaller, the
// installed binary and whether the process is root.
var (
	detectInstallFn    = agentuninstall.Detect
	spawnUninstallerFn = agentuninstall.Spawn
	agentExecutableFn  = os.Executable
	isRootFn           = func() bool { return os.Geteuid() == 0 }
)

// reportUninstallTimeout bounds agent_report_uninstall: the uninstaller
// stops the service agentuninstall.StartDelay after it was started.
const reportUninstallTimeout = 10 * time.Second

// agentUninstallHandler is agent-uninstall. Both builds have it: removing
// the agent changes only the agent, like agent-update (#547).
//
// Order (contract §5): find the install, get the token, check it, start the
// detached uninstaller (which waits before it stops the service), return.
// The executor then reports the task's success and calls AfterReport, which
// sends agent_report_uninstall: that revokes the agent, so it must come
// last. Anything that fails before the uninstaller starts fails the task
// with nothing removed. The token is never logged, stored or put in the
// note.
type agentUninstallHandler struct {
	mu      sync.Mutex
	methods map[string]agentuninstall.Method // task id → method, for AfterReport
}

func init() { Register(&agentUninstallHandler{}) }

func (h *agentUninstallHandler) Slugs() []string { return []string{AgentUninstallSlug} }

func (h *agentUninstallHandler) Run(ctx context.Context, cfg *config.Config, task taskstore.Task) (string, error) {
	agentUninstallMu.RLock()
	hooks := agentUninstallHooks
	agentUninstallMu.RUnlock()
	if hooks == nil || hooks.Grant == nil {
		return "", errors.New("agent-uninstall: unavailable: the agent isn't fully started")
	}
	if cfg == nil || cfg.Path == "" {
		return "", errors.New("agent-uninstall: no config path")
	}
	if runtime.GOOS != "windows" && !isRootFn() {
		return "", errors.New("agent-uninstall needs root")
	}

	inst, err := detectInstallFn()
	if err != nil {
		return "", err
	}
	token, err := hooks.Grant(ctx, task.ID)
	if err != nil {
		return "", err
	}
	if err := checkUninstallToken(ctx, cfg.Path, token, hooks.SyncProtection); err != nil {
		return "", err
	}
	exe, err := agentExecutableFn()
	if err != nil {
		return "", fmt.Errorf("could not start the uninstaller: %w", err)
	}
	opts := agentuninstall.SpawnOptions{
		Install:    inst,
		ExePath:    exe,
		ConfigPath: cfg.Path,
		Delay:      agentuninstall.StartDelay,
	}
	if inst.Method == agentuninstall.MethodMSI {
		opts.Token = token
	}
	if err := spawnUninstallerFn(opts); err != nil {
		return "", fmt.Errorf("could not start the uninstaller: %w", err)
	}
	log.Printf("Executor: agent-uninstall: uninstaller started (method %s); the service stops in %s", inst.Method, agentuninstall.StartDelay)

	h.mu.Lock()
	if h.methods == nil {
		h.methods = map[string]agentuninstall.Method{}
	}
	h.methods[task.ID] = inst.Method
	h.mu.Unlock()

	return resultNote(fmt.Sprintf("agent uninstall started (%s)", inst.Method), struct {
		Uninstalling bool                  `json:"uninstalling"`
		Method       agentuninstall.Method `json:"method"`
	}{true, inst.Method}), nil
}

// checkUninstallToken is `sentinelgo uninstall-check` against the synced
// hash. A token that doesn't match is checked again after a fresh sync,
// since the console may have rotated it since the last one.
func checkUninstallToken(ctx context.Context, cfgPath, token string, sync func(context.Context) error) error {
	path := uninstallprotect.StatePath(cfgPath)
	d, err := uninstallprotect.CheckFile(path, token)
	if err != nil {
		log.Printf("Executor: agent-uninstall: protection state unreadable, treating it as not synced: %v", err)
	}
	if d.Allowed() {
		return nil
	}
	if sync != nil {
		if err := sync(ctx); err != nil {
			log.Printf("Executor: agent-uninstall: protection re-sync failed: %v", err)
		} else if d, _ = uninstallprotect.CheckFile(path, token); d.Allowed() {
			return nil
		}
	}
	return fmt.Errorf("uninstall token does not match this device's (%s); nothing was removed", d)
}

// AfterReport sends agent_report_uninstall once the task's success has
// been reported. Best effort.
func (h *agentUninstallHandler) AfterReport(ctx context.Context, _ *config.Config, task taskstore.Task) {
	h.mu.Lock()
	method, ok := h.methods[task.ID]
	delete(h.methods, task.ID)
	h.mu.Unlock()
	if !ok {
		return
	}
	agentUninstallMu.RLock()
	hooks := agentUninstallHooks
	agentUninstallMu.RUnlock()
	if hooks == nil || hooks.Report == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, reportUninstallTimeout)
	defer cancel()
	err := hooks.Report(rctx, agentuninstall.Report{
		Reason:       agentuninstall.ReasonConsole,
		TaskID:       task.ID,
		Method:       method,
		AgentVersion: config.Version,
	})
	if err != nil {
		log.Printf("Executor: agent-uninstall: %s failed (best effort): %v", agentuninstall.ReportRPC, err)
	}
}
