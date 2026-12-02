package internal

import (
	"context"
	"log"
	"runtime"

	"sentinelgo/internal/agentuninstall"
	"sentinelgo/internal/config"
	"sentinelgo/internal/scheduler"
	authsvc "sentinelgo/internal/service/auth"
	"sentinelgo/internal/service/task/native"
	"sentinelgo/internal/supabase"
	"sentinelgo/internal/uninstallprotect"
)

// startUninstallProtection schedules the uninstall token sync (#566) and
// sets up agent-uninstall (#578). The sync is Windows only: the console
// shows a device's token on Windows devices, and only the MSI runs the
// check. Both builds have both: the sync stops a removal and changes nothing
// on the device, and removing the agent changes only the agent.
func (mi *MainIntegration) startUninstallProtection() {
	if mi.cfg.Path == "" {
		return
	}
	var s *uninstallprotect.Syncer
	if runtime.GOOS == "windows" {
		s = mi.scheduleUninstallProtection()
	}
	mi.setAgentUninstallHooks(s)
}

// scheduleUninstallProtection adds the sync task and returns its syncer.
func (mi *MainIntegration) scheduleUninstallProtection() *uninstallprotect.Syncer {
	cfg := mi.cfg
	s := uninstallprotect.NewSyncer(
		func() uninstallprotect.RPC { return supabase.FromConfig(cfg) },
		uninstallprotect.Retrier(authRetrier(cfg, mi.authSvc)),
		uninstallprotect.StatePath(cfg.Path))
	err := mi.scheduler.AddTask(&scheduler.Task{
		Name:     "uninstall-protection-sync",
		Interval: uninstallprotect.TickInterval,
		Enabled:  true,
		Handler:  uninstallProtectionHandler(s),
	})
	if err != nil {
		log.Printf("Warning: uninstall protection sync not scheduled: %v", err)
	}
	return s
}

// setAgentUninstallHooks gives agent-uninstall (#578) its server calls. s
// is nil where the agent doesn't sync the protection state.
func (mi *MainIntegration) setAgentUninstallHooks(s *uninstallprotect.Syncer) {
	cfg := mi.cfg
	retry := agentuninstall.Retrier(authRetrier(cfg, mi.authSvc))
	hooks := &native.AgentUninstallHooks{
		Grant: func(ctx context.Context, taskID string) (string, error) {
			return agentuninstall.Grant(ctx, supabase.FromConfig(cfg), retry, taskID)
		},
		Report: func(ctx context.Context, r agentuninstall.Report) error {
			return agentuninstall.SendReport(ctx, supabase.FromConfig(cfg), retry, r)
		},
	}
	if s != nil {
		hooks.SyncProtection = s.SyncNow
	}
	native.SetAgentUninstall(hooks)
}

// uninstallProtectionHandler syncs unless the session is degraded (the
// token-refresh task recovers it).
func uninstallProtectionHandler(s *uninstallprotect.Syncer) scheduler.TaskHandler {
	return func(ctx context.Context, _ *config.Config, authSvc *authsvc.Service) error {
		if authSvc != nil && !authSvc.Healthy() {
			log.Printf("Scheduler: auth degraded, skipping uninstall-protection-sync until session recovers")
			return nil
		}
		return s.Tick(ctx)
	}
}
