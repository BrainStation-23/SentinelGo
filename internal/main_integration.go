package internal

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/consent"
	"sentinelgo/internal/dlp"
	"sentinelgo/internal/dlp/channel"
	"sentinelgo/internal/dlp/events"
	"sentinelgo/internal/dlp/filedlp"
	"sentinelgo/internal/dlp/ipc"
	"sentinelgo/internal/dlp/netctl"
	"sentinelgo/internal/dlp/notify"
	"sentinelgo/internal/dlp/policy"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/dlp/uploadproxy"
	"sentinelgo/internal/emergencylog"
	"sentinelgo/internal/localadmin"
	"sentinelgo/internal/logging"
	"sentinelgo/internal/mdmenroll"
	"sentinelgo/internal/sanitize"
	"sentinelgo/internal/scheduler"
	agentsvc "sentinelgo/internal/service/agent"
	authsvc "sentinelgo/internal/service/auth"
	dlpsvc "sentinelgo/internal/service/dlp"
	servicessvc "sentinelgo/internal/service/services"
	swsvc "sentinelgo/internal/service/software"
	tasksvc "sentinelgo/internal/service/task"
	"sentinelgo/internal/service/task/native"
	"sentinelgo/internal/startup"
	"sentinelgo/internal/store"
	"sentinelgo/internal/supabase"
	"sentinelgo/internal/updater"
)

// startupTokenSkew is how much validity a stored access token must still have
// for startup to reuse it instead of minting a fresh session via agent-login.
const startupTokenSkew = 5 * time.Minute

// taskManagerStopTimeout bounds how long Stop waits for the TaskManager's Run
// goroutine to return after its context is cancelled. A task that ignores
// cancellation must not hang service shutdown indefinitely (service managers
// kill a service that is slow to stop). A var so tests can shorten it.
var taskManagerStopTimeout = 10 * time.Second

// Hooks over the side effects Start reaches for (network update check, the
// default scheduler task set, OS service/software enumeration). Production
// uses the real implementations; tests swap them so the startup flow and task
// handlers run hermetically, without network, slow OS scans or binary replacement.
var (
	startupUpdateCheck = updater.StartupUpdateCheck
	defaultTasks       = scheduler.CreateDefaultTasks
	collectServices    = (*servicessvc.ServicesService).GetServiceList
	collectSoftware    = (*swsvc.SoftwareService).GetSoftwareListWithStatus
	runTaskManager     = (*tasksvc.TaskManager).Run
)

// MainIntegration orchestrates the agent's runtime components (auth, scheduler,
// logging, task manager) as described in docs/08-project-overview.md. It wires together
// collaborators it is given and drives their startup/shutdown ordering; the
// concrete dependencies are supplied at construction time.
type MainIntegration struct {
	cfg       *config.Config
	scheduler *scheduler.Scheduler
	authSvc   *authsvc.Service
	// loggingService is the audit-log pipeline; nil while audit logs are off.
	// The server can turn it on and off at runtime (#466), so it is read and
	// written under loggingMu. loggingStopped is set by Stop so a late server
	// config can't restart it during shutdown.
	loggingService *logging.LoggingIntegration
	loggingMu      sync.Mutex
	loggingStopped bool
	// runCtx is the context Start ran with; a server config that turns audit
	// logs back on starts the pipeline on it.
	runCtx context.Context
	// serverCfgWG tracks the goroutines that reconcile the components with
	// an applied server config; Stop waits for them.
	serverCfgWG sync.WaitGroup
	taskManager *tasksvc.TaskManager
	// consentRunner asks the device's owner about command requests (#581);
	// nil when consent isn't wired. Read under mu.
	consentRunner *consent.Runner
	// taskManagerCancel cancels the context the TaskManager Run goroutine runs
	// on; taskManagerDone is closed when that goroutine returns. Stop uses them
	// to stop and join Run before the task store is closed.
	taskManagerCancel context.CancelFunc
	taskManagerDone   chan struct{}

	// localAdminCancel stops the local admin expiry loop (#388);
	// localAdminDone is closed when it returns.
	localAdminCancel context.CancelFunc
	localAdminDone   chan struct{}

	servicesStore *store.ServicesStore
	softwareStore *store.SoftwareStore
	dlpManager    *dlp.Manager
	dlpSyncer     *dlp.Syncer
	dlpEvents     *store.DLPEventStore
	// yara is threat hunting: ruleset sync, scan workers, scans and the
	// event queue (#411-#416); nil when not started.
	yara *yaraState
	// mu protects sessions against concurrent access between notifyUser
	// (which reads it) and Stop (which nils it).
	mu sync.Mutex
	// sessions runs a helper in each user session whenever the agent runs:
	// DLP enforces through it, and notify-user shows notifications with it.
	sessions session.Service
	// mdmOfferCancel and mdmOfferDone stop and join the Enroll now offers
	// (#545); nil when they don't run. Guarded by mu.
	mdmOfferCancel context.CancelFunc
	mdmOfferDone   chan struct{}
}

// newSessions returns the session helper service (replaced in tests, which
// must not start helpers on the machine running them).
var newSessions = session.New

// NewMainIntegration wires the production dependencies and returns a ready
// MainIntegration. Use NewMainIntegrationWith to inject collaborators (e.g. in
// tests).
func NewMainIntegration(cfg *config.Config) *MainIntegration {
	return NewMainIntegrationWith(cfg, scheduler.NewScheduler())
}

// NewMainIntegrationWith builds a MainIntegration from injected collaborators,
// allowing callers (and tests) to supply their own scheduler. The auth service,
// logging service, and task manager are created during Start because they
// depend on the validated config and the run context.
func NewMainIntegrationWith(cfg *config.Config, sched *scheduler.Scheduler) *MainIntegration {
	return &MainIntegration{
		cfg:       cfg,
		scheduler: sched,
	}
}

// ErrConfigInvalid wraps the error Start returns when the configuration fails
// validation, so the service layer can report it with its own exit code.
var ErrConfigInvalid = errors.New("configuration validation failed")

// Start initializes and starts all services according to the execution flow.
// It orchestrates a fixed sequence of init steps; each step is a focused method
// so the ordering is explicit and individually testable.
func (mi *MainIntegration) Start(ctx context.Context) error {
	mi.runCtx = ctx
	startup.Begin()
	mi.logStartup()

	// Point the emergency log at the runtime directory (sibling of config.json)
	// before anything else, so even a config-validation failure is recordable.
	// A failure here is non-fatal: Record degrades to echoing to the standard log.
	if err := emergencylog.Init(filepath.Dir(mi.cfg.Path)); err != nil {
		log.Printf("Warning: emergency log init failed (events echo to log only): %v", err)
	}

	// After a self-update: count this start and watch for the health
	// check, or log a rollback the update watchdog did (#503).
	updater.StartHealthCheck(ctx, mi.cfg)

	// 1. Validate configuration before doing anything that depends on it.
	if err := mi.cfg.ValidateConfiguration(); err != nil {
		emergencylog.Record("startup", "config validation failed: %v", err)
		return fmt.Errorf("%w: %w", ErrConfigInvalid, err)
	}

	// 2. Kick off a startup update check (async, best-effort).
	mi.maybeStartupUpdateCheck(ctx)

	// 3. Initialize authentication (service, session, preemptive refresh).
	mi.initAuth(ctx)

	// 4. Build and register the scheduled tasks.
	if err := mi.configureScheduledTasks(); err != nil {
		return err
	}

	// 5. Start the audit log service if enabled.
	if err := mi.startLoggingService(ctx); err != nil {
		return err
	}

	// 6. Start the session helpers and DLP (DLP enforces nothing when
	// dlp_enabled is false or no policy is cached; the helpers still run for
	// notify-user).
	mi.startDLP(ctx)

	// 6b. Schedule the npm/PyPI/Composer inventory (#421).
	mi.startPackageSync()

	// 6c. Threat hunting (YARA): after auth and DLP (whose worker binary
	// the scan workers share), before the task manager accepts yara-scan
	// (#416).
	mi.startYARA()

	// 6d. Local admin password rotation with escrow (#361, Windows): before
	// the task manager accepts admin-password-rotate.
	mi.startAdminPassword()

	// 6e. Sync the uninstall token's hash for uninstall-check (#566,
	// Windows), and agent-uninstall's server calls (#578).
	mi.startUninstallProtection()

	// 7. Start the task manager (polling + execution) if enabled.
	mi.startTaskManager(ctx)

	// 7b. End time-limited admin grants on time, without the server (#388).
	mi.startLocalAdminExpiry(ctx)

	// 8. Start the task scheduler.
	if err := mi.scheduler.Start(mi.cfg, mi.authSvc); err != nil {
		emergencylog.Record("startup", "scheduler failed to start: %v", err)
		return fmt.Errorf("failed to start scheduler: %w", err)
	}

	// 9. Apply the server's agent settings from RPC replies (#466). Registered
	// last, once every component it adjusts exists; a block sent earlier is
	// applied from the next reply, since its version is still new then.
	mi.watchServerConfig()

	log.Printf("SentinelGo main integration started successfully")
	return nil
}

// servicesDBPath returns the path for the services SQLite database, placed in
// the same directory as config.json.
func (mi *MainIntegration) servicesDBPath() string {
	return filepath.Join(filepath.Dir(mi.cfg.Path), "sentinelgo_services.db")
}

// logStartup logs the startup banner and key config flags.
func (mi *MainIntegration) logStartup() {
	log.Printf("Starting SentinelGo main integration...")
	log.Printf("Config path: %s", sanitize.ForLog(mi.cfg.Path))
	log.Printf("Audit logs enabled: %v", mi.cfg.GetAuditLogsEnabled())
	if v := mi.cfg.ServerConfigVersion(); v > 0 {
		e := mi.cfg.Effective()
		log.Printf("Server config v%d in effect: task_polling=%v log_flush=%v software_sync=%v services_sync=%v",
			v, e.TaskPollingInterval, e.LogFlushInterval, e.SoftwareSyncInterval, e.ServicesSyncInterval)
	}
	log.Printf("Log storage enabled: %v", mi.cfg.LogStorageEnabled)
	log.Printf("DLP enabled: %v", mi.cfg.DLPEnabled)
}

// startupUpdateWait caps how long the startup update check waits for the
// first inventory upload to be accepted (#675). A var so tests can shorten it.
var startupUpdateWait = 2 * time.Minute

// maybeStartupUpdateCheck performs an async startup update check when
// auto-update is enabled. Failures are logged but do not block startup.
//
// It first waits until the first hardware/OS inventory upload is accepted, or
// startupUpdateWait passes (#675): applying an update restarts the agent, and
// would otherwise drop the first inventory of this start. On a binary that was
// just self-updated, that upload is also its health check (#503).
func (mi *MainIntegration) maybeStartupUpdateCheck(ctx context.Context) {
	if !mi.cfg.AutoUpdate {
		return
	}
	log.Println("Auto-update is enabled, performing startup update check once the first inventory is sent...")
	// Read the hooks here, not in the goroutine, which can outlive a test
	// that swaps them back.
	wait, accepted, check := startupUpdateWait, startup.InventoryAccepted(), startupUpdateCheck
	go func() {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-accepted:
		case <-timer.C:
			log.Printf("Startup update check: no inventory accepted within %v; checking now", wait)
		}
		if err := check(ctx, mi.cfg); err != nil {
			log.Printf("Startup update check failed: %v", err)
		}
	}()
}

// initAuth creates the auth service and establishes a session. It mints a fresh
// session via agent-login unless a stored access token is still comfortably
// valid (a quick restart), in which case that token is reused. Failures are
// non-fatal: the scheduler's recovery loop keeps retrying, gated by the auth
// circuit breaker, so a transient outage at boot does not crash the service.
func (mi *MainIntegration) initAuth(ctx context.Context) {
	mi.authSvc = authsvc.NewService(mi.cfg.SupabaseURL, mi.cfg.SupabaseKey)
	// Every update path (startup check, auto-update, agent-update task) can now
	// recover an expired token instead of failing until the next refresh.
	updater.SetAuthRetrier(mi.authSvc)

	if tok := mi.cfg.GetAccessToken(); tok != "" && !authsvc.ShouldRefresh(tok, startupTokenSkew) {
		if err := mi.authSvc.InitSession(mi.cfg); err == nil {
			log.Printf("Auth: reusing stored access token (still valid)")
			return
		} else {
			log.Printf("Warning: session init from stored token failed: %v", err)
		}
	}

	if err := mi.authSvc.Login(ctx, mi.cfg); err != nil {
		log.Printf("Warning: startup agent-login failed (will retry in background): %v", sanitize.ForLog(err.Error()))
	}
}

// configureScheduledTasks builds the default task set, applies config-driven
// intervals and enable flags, and registers each task with the scheduler.
func (mi *MainIntegration) configureScheduledTasks() error {
	tasks := defaultTasks()

	for i := range tasks {
		switch tasks[i].Name {
		case "auto-update":
			tasks[i].Enabled = mi.cfg.AutoUpdate
			tasks[i].Interval = mi.cfg.GetAutoUpdateInterval()
		case "agent-info-update":
			tasks[i].Interval = mi.cfg.GetAgentInfoUpdateInterval()
		case "software-sync":
			tasks[i].Interval = mi.cfg.GetSoftwareInfoUpdateInterval()
			tasks[i].InitialRun = scheduler.InitialRunFirst // #673
			if h := mi.softwareSyncHandler(); h != nil {
				tasks[i].Handler = h
			}
		}
	}

	// Append services-collect task with a closure that captures the store so the
	// DB is opened once and stays open for the lifetime of the scheduler.
	if servicesTask := mi.buildServicesTask(); servicesTask != nil {
		tasks = append(tasks, servicesTask)
	}

	for _, task := range tasks {
		if err := mi.scheduler.AddTask(task); err != nil {
			return fmt.Errorf("failed to add task %s: %w", task.Name, err)
		}
	}

	log.Printf("Scheduler intervals: agent-info=%v, software-sync=%v, auto-update=%v, token-refresh=1m, services-collect=%v",
		mi.cfg.GetAgentInfoUpdateInterval(),
		mi.cfg.GetSoftwareInfoUpdateInterval(),
		mi.cfg.GetAutoUpdateInterval(),
		mi.cfg.GetServicesUpdateInterval(),
	)
	return nil
}

// buildServicesTask constructs the services-collect scheduler task. The store
// is opened here and captured in the handler closure so it lives for the
// duration of the scheduler. Returns nil if the store cannot be initialised
// (logged as a warning; the rest of the agent continues normally).
func (mi *MainIntegration) buildServicesTask() *scheduler.Task {
	svcStore, err := store.NewServicesStore(mi.servicesDBPath())
	if err != nil {
		log.Printf("Warning: failed to open services store, services-collect disabled: %v", err)
		return nil
	}
	mi.servicesStore = svcStore

	return &scheduler.Task{
		Name:       "services-collect",
		Interval:   mi.cfg.GetServicesUpdateInterval(),
		Enabled:    mi.cfg.ServicesSyncEnabled,
		Handler:    mi.servicesCollectHandler(svcStore),
		InitialRun: scheduler.InitialRunFirst, // #673
	}
}

// servicesCollectHandler returns the TaskHandler for the services-collect task.
// Extracted to keep buildServicesTask under the cognitive complexity limit.
func (mi *MainIntegration) servicesCollectHandler(svcStore *store.ServicesStore) scheduler.TaskHandler {
	return func(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
		if !cfg.ServicesSyncEnabled {
			return nil
		}
		if authSvc != nil && !authSvc.Healthy() {
			log.Printf("Scheduler: auth degraded, skipping services-collect until session recovers")
			return nil
		}

		svc := servicessvc.NewServicesService()
		svc.SetSupabaseURL(cfg.SupabaseURL)

		list := collectServices(svc)
		if len(list) == 0 {
			log.Printf("services-collect: no services found this cycle; skipping store")
			return nil
		}
		log.Printf("services-collect: %s services collected", sanitize.ForLog(fmt.Sprintf("%d", len(list))))

		if err := svcStore.Upsert(cfg.DeviceID, list); err != nil {
			return fmt.Errorf("services-collect: store upsert: %w", err)
		}

		activeKeys := make([]string, len(list))
		for i, s := range list {
			activeKeys[i] = s.Name + "\x00" + s.Source
		}
		if err := svcStore.DeleteNotIn(cfg.DeviceID, activeKeys); err != nil {
			log.Printf("services-collect: prune stale entries: %v", err)
		}

		var skipped bool
		send := func() error {
			var err error
			skipped, err = svc.SendByRPCIfChanged(ctx, cfg.DeviceID, list, cfg)
			return err
		}
		if authSvc != nil {
			send = func() error {
				return authSvc.DoWithAuthRetry(ctx, cfg, func() error {
					var err error
					skipped, err = svc.SendByRPCIfChanged(ctx, cfg.DeviceID, list, cfg)
					return err
				})
			}
		}
		if err := send(); err != nil {
			return err
		}
		startup.Uploaded(startup.KindServices, skipped)
		return nil
	}
}

// softwareDBPath returns the path for the software SQLite catalog, placed in the
// same directory as config.json.
func (mi *MainIntegration) softwareDBPath() string {
	return filepath.Join(filepath.Dir(mi.cfg.Path), store.SoftwareDBName)
}

// softwareSyncHandler opens the local software catalog and returns a store-backed
// software-sync handler (collect → upsert → guarded prune → send). It returns nil
// when the store cannot be opened, in which case the default direct-send handler
// from CreateDefaultTasks is kept (logged; the agent continues normally).
func (mi *MainIntegration) softwareSyncHandler() scheduler.TaskHandler {
	if !mi.cfg.SoftwareSyncEnabled {
		// Keep the default no-op handler; don't create an unused catalog file.
		return nil
	}
	swStore, err := store.NewSoftwareStore(mi.softwareDBPath())
	if err != nil {
		log.Printf("Warning: failed to open software store, falling back to direct send: %v", err)
		return nil
	}
	mi.softwareStore = swStore

	return func(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
		if !cfg.SoftwareSyncEnabled {
			return nil
		}
		if authSvc != nil && !authSvc.Healthy() {
			log.Printf("Scheduler: auth degraded, skipping software-sync until session recovers")
			return nil
		}

		svc := swsvc.NewSoftwareService()
		svc.SetSupabaseURL(cfg.SupabaseURL)

		list, complete := collectSoftware(svc)
		if len(list) == 0 {
			log.Printf("[software] no software found this cycle; skipping store and upload")
			return nil
		}

		var skipped bool
		send := func() error {
			var err error
			skipped, err = svc.SyncCatalog(ctx, swStore, cfg.DeviceID, list, complete, cfg)
			return err
		}
		if authSvc != nil {
			send = func() error {
				return authSvc.DoWithAuthRetry(ctx, cfg, func() error {
					var err error
					skipped, err = svc.SyncCatalog(ctx, swStore, cfg.DeviceID, list, complete, cfg)
					return err
				})
			}
		}
		if err := send(); err != nil {
			return err
		}
		startup.Uploaded(startup.KindSoftware, skipped)
		return nil
	}
}

// startLoggingService starts the audit log collection pipeline when enabled.
func (mi *MainIntegration) startLoggingService(ctx context.Context) error {
	mi.loggingMu.Lock()
	defer mi.loggingMu.Unlock()
	return mi.startLoggingServiceLocked(ctx)
}

// startLoggingServiceLocked is startLoggingService with loggingMu held.
func (mi *MainIntegration) startLoggingServiceLocked(ctx context.Context) error {
	if !mi.cfg.GetAuditLogsEnabled() {
		if mi.cfg.AuditLogsDisabledByServer() {
			log.Printf("Audit logs disabled by server")
		} else {
			log.Printf("Audit logs disabled in config (audit_logs_enabled=false)")
		}
		return nil
	}

	log.Printf("Audit logs enabled, starting logging service...")
	svc, err := logging.NewLoggingIntegration(mi.cfg)
	if err != nil {
		return fmt.Errorf("failed to create logging service: %w", err)
	}
	if mi.authSvc != nil {
		svc.SetAuth(mi.authSvc)
	}
	if err := svc.Start(ctx); err != nil {
		return fmt.Errorf("failed to start logging service: %w", err)
	}
	mi.loggingService = svc
	log.Printf("Audit log service started successfully")
	return nil
}

// dlpPolicySyncTick is how often the dlp-policy-sync task wakes up. The poll
// itself follows the bundle's poll_interval_seconds (see dlp.Syncer.Due).
const dlpPolicySyncTick = time.Minute

// startDLP starts the DLP manager from the cached policy, then registers the
// dlp-policy-sync task (the scheduler hasn't started yet). It decides from the
// kill switches whether to run session helpers; with dlp_enabled false it
// starts nothing and doesn't poll. Errors are logged, never fatal: DLP must
// not keep the rest of the agent from running.
func (mi *MainIntegration) startDLP(ctx context.Context) {
	cfg := mi.cfg
	// The read-only build has no upload inspection: clear what a full build
	// may have left behind (#547).
	if !buildflavor.DLPEnforcement {
		removeUploadLeftovers(cfg)
	}
	cache := policy.NewCache(filepath.Join(filepath.Dir(cfg.Path), policy.CacheFileName))
	fetcher := dlpsvc.New(func() *supabase.Client { return supabase.FromConfig(cfg) })

	// Helper events go to the evidence queue (when it opens).
	var sink channel.EventSink = discardEvents{}
	if cfg.DLPEnabled {
		if q := mi.startDLPEventSync(fetcher); q != nil {
			sink = dlp.NewQueueSink(q)
		}
	}
	// The helpers run whether or not DLP enforces, so notify-user can reach
	// the signed-in user; DLP only sets their policy.
	sup := newSessions(sink)
	// A click on the consent badge asks the owner again (#581).
	sup.OnTrayOpen(mi.consentTrayOpened)
	sup.Apply(ctx, nil)
	mi.mu.Lock()
	mi.sessions = sup
	mi.mu.Unlock()
	agentsvc.SetSessionsSource(func() []agentsvc.SessionReport { return sessionReports(sup.Sessions()) })
	// The read-only build leaves these hooks out, so their code isn't in
	// the binary (#547).
	if buildflavor.NotifyUser {
		native.SetUserNotifier(mi.notifyUser)
		native.SetUserModal(mi.modalUser)
	}
	if buildflavor.MDMEnroll {
		native.SetMDMEnroller(mi.mdmEnrollHook(cfg))
	}
	if buildflavor.DeviceActions {
		native.SetMDMSyncer(mi.mdmSyncHook(cfg))
		native.SetMDMUnenroller(mi.mdmUnenrollHook(cfg))
	}

	m := dlp.NewManager(cfg.DLPEnabled, cache, session.PolicyOnly(sup))
	if cfg.DLPEnabled {
		// File DLP (Linux: fanotify; Windows and macOS: scan after the
		// write and device control, no driver or system extension): runs
		// in the service, scans in sandboxed
		// workers started from this binary. Off until a bundle enables a file
		// channel.
		if exe, err := os.Executable(); err == nil {
			// The file channels' events are counted per channel for the
			// status (pilot rollout, #430) on their way to the queue.
			tally := filedlp.NewTally(sink, time.Now())
			m.SetFileSummary(tally.Summary)
			enforcer := mi.fileEnforcer(cfg, fetcher, sup, tally, exe)
			m.SetFiles(enforcer)
			// Windows: the helpers hand over files on shares and sync folders (#330).
			if fr, ok := sup.(interface{ SetFileReceiver(session.FileReceiver) }); ok {
				if t, ok := enforcer.(filedlp.UserFileTaker); ok {
					fr.SetFileReceiver(t.TakeUserFile)
				}
			}
		}
	}
	if err := m.Start(ctx); err != nil {
		log.Printf("Warning: DLP failed to start: %v", err)
		return
	}
	mi.dlpManager = m
	if !cfg.DLPEnabled {
		return
	}

	mi.dlpSyncer = dlp.NewSyncer(fetcher, cache, m, config.Version, dlpCapabilities)
	err := mi.scheduler.AddTask(&scheduler.Task{
		Name:     "dlp-policy-sync",
		Interval: dlpPolicySyncTick,
		Enabled:  true,
		Handler:  dlpPolicySyncHandler(mi.dlpSyncer),
	})
	if err != nil {
		log.Printf("Warning: DLP policy sync not scheduled: %v", err)
	}
	native.SetDLPPolicySync(mi.dlpSyncNow)
}

// removeUploadLeftoversFn is uploadproxy.RemoveLeftovers; replaced in tests.
var removeUploadLeftoversFn = uploadproxy.RemoveLeftovers

// removeUploadLeftovers removes upload inspection's system proxy setting,
// direct block and CA left by a full build that didn't stop cleanly.
func removeUploadLeftovers(cfg *config.Config) {
	if cfg.Path == "" {
		return
	}
	if err := removeUploadLeftoversFn(filepath.Dir(cfg.Path)); err != nil {
		log.Printf("Warning: could not remove what upload inspection left behind: %v", err)
	}
}

// fileEnforcer builds file DLP: the file hook (Linux: fanotify; Windows and
// macOS: scan after the write and device control, no driver or system
// extension), which scans in sandboxed workers started from exe. The full
// build adds network controls (#427, Windows) and upload inspection (#344);
// the read-only build leaves both out of the binary and only monitors
// (#547). Each is off until the bundle turns it on.
func (mi *MainIntegration) fileEnforcer(cfg *config.Config, fetcher *dlpsvc.Service, sup session.Service, tally *filedlp.Tally, exe string) filedlp.Enforcer {
	opts := filedlp.Options{Sink: tally, Exe: exe, ConfigDir: filepath.Dir(cfg.Path),
		Notifier: sessionNotifier{sup}, RequestException: mi.exceptionRequester(cfg, fetcher)}
	if !buildflavor.DLPEnforcement {
		return filedlp.New(opts)
	}
	// The file hook finds the taints, the controller applies them.
	netControls := netctl.New(netctl.Options{})
	opts.NetworkTaint = netControls
	files := filedlp.New(opts)
	// On Linux the helpers set each user's desktop proxy (#426).
	uploads := uploadproxy.NewService(uploadproxy.ServiceOptions{Sink: tally, Exe: exe, ConfigDir: filepath.Dir(cfg.Path),
		SessionProxy: sessionProxySetter(sup)})
	return netctl.With(uploadproxy.WithUploads(files, uploads), netControls)
}

// mdmEnrollHook is the mdm-enroll task (#350): the enroller gets the device
// enrolled through ADE or by presenting a profile to the console user's
// session helper.
func (mi *MainIntegration) mdmEnrollHook(cfg *config.Config) native.MDMEnroller {
	retry := func(ctx context.Context, fn func() error) error {
		if mi.authSvc == nil {
			return fn()
		}
		return mi.authSvc.DoWithAuthRetry(ctx, cfg, fn)
	}
	// Macs offer Enroll now until enrolled (#545); helpers elsewhere can't.
	var offer func(ctx context.Context, sessionID string, o ipc.OfferEnroll) (bool, error)
	if mdmenroll.OfferEnrollForUser != nil {
		offer = func(ctx context.Context, sessionID string, o ipc.OfferEnroll) (bool, error) {
			mi.mu.Lock()
			sup := mi.sessions
			mi.mu.Unlock()
			if sup == nil {
				return false, session.ErrNoHelper
			}
			return sup.OfferEnroll(ctx, sessionID, o)
		}
	}
	e := mdmenroll.New(mdmenroll.Deps{
		OurHost:        func() string { return cfg.MDMHost },
		FetchProfile:   mdmenroll.ProfileFetcher(func() *supabase.Client { return supabase.FromConfig(cfg) }, retry),
		ConsoleSession: mdmenroll.ConsoleSession,
		UserActive:     mdmenroll.UserActive,
		OfferState:     mdmenroll.OfferStatePath(cfg.Path),
		RenewADE:       mdmenroll.RenewADE,
		FetchWindowsEnrollment: mdmenroll.WindowsEnrollmentFetcher(
			func() *supabase.Client { return supabase.FromConfig(cfg) }, retry),
		RegisterWindows: mdmenroll.RegisterWindows,
		PresentURL: func(ctx context.Context, sessionID string, u ipc.OpenURL) error {
			mi.mu.Lock()
			sup := mi.sessions
			mi.mu.Unlock()
			if sup == nil {
				return session.ErrNoHelper
			}
			return sup.OpenURL(ctx, sessionID, u)
		},
		Present: func(ctx context.Context, sessionID string, p ipc.OpenProfile) error {
			mi.mu.Lock()
			sup := mi.sessions
			mi.mu.Unlock()
			if sup == nil {
				return session.ErrNoHelper
			}
			return sup.OpenProfile(ctx, sessionID, p)
		},
		Offer: offer,
	})
	if offer != nil {
		mi.startMDMOffers(e)
	}
	return func(ctx context.Context, payload map[string]interface{}) (string, error) {
		req, err := mdmenroll.ParseRequest(payload)
		if err != nil {
			return "", err
		}
		out, err := e.Enroll(ctx, req)
		if err != nil {
			return "", err
		}
		return out.String(), nil
	}
}

// startMDMOffers runs the Enroll now offers (#545) until Stop.
func (mi *MainIntegration) startMDMOffers(e *mdmenroll.Enroller) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	mi.mu.Lock()
	mi.mdmOfferCancel, mi.mdmOfferDone = cancel, done
	mi.mu.Unlock()
	go func() {
		defer close(done)
		e.RunOffers(ctx)
	}()
}

// stopMDMOffers stops the Enroll now offers and waits for an offer in
// flight to end.
func (mi *MainIntegration) stopMDMOffers() {
	mi.mu.Lock()
	cancel, done := mi.mdmOfferCancel, mi.mdmOfferDone
	mi.mdmOfferCancel, mi.mdmOfferDone = nil, nil
	mi.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	select {
	case <-done:
	case <-time.After(taskManagerStopTimeout):
		log.Printf("Warning: MDM enrollment offers did not stop within %v", taskManagerStopTimeout)
	}
}

// mdmSyncHook is the mdm-sync task (#357): start an MDM session for our
// enrollment now.
func (mi *MainIntegration) mdmSyncHook(cfg *config.Config) native.MDMSyncer {
	s := mdmenroll.NewSyncer(func() string { return cfg.MDMHost })
	return func(ctx context.Context, payload map[string]interface{}) (string, error) {
		host, _ := payload["mdm_host"].(string)
		out, err := s.Sync(ctx, host)
		if err != nil {
			return "", err
		}
		return out.String(), nil
	}
}

// mdmUnenrollHook is the mdm-unenroll task (#356): remove this
// deployment's enrollment when the console asks.
func (mi *MainIntegration) mdmUnenrollHook(cfg *config.Config) native.MDMUnenroller {
	u := mdmenroll.NewUnenroller(func() string { return cfg.MDMHost })
	return func(ctx context.Context, payload map[string]interface{}) (string, error) {
		host, _ := payload["mdm_host"].(string)
		out, err := u.Unenroll(ctx, host)
		if err != nil {
			return "", err
		}
		return out.String(), nil
	}
}

// dlpSyncNow polls for the DLP policy immediately (native task
// dlp_sync_policy, "push policy now") and reports what is applied.
func (mi *MainIntegration) dlpSyncNow(ctx context.Context) (version, state string, err error) {
	poll := func() error { return mi.dlpSyncer.Sync(ctx) }
	if mi.authSvc != nil {
		err = mi.authSvc.DoWithAuthRetry(ctx, mi.cfg, poll)
	} else {
		err = poll()
	}
	snap := mi.dlpManager.Snapshot()
	return snap.Version, string(snap.State), err
}

// notifyUser is the notify-user hook: it shows n in every session with a
// connected helper, and lists the signed-in users it couldn't reach.
func (mi *MainIntegration) notifyUser(ctx context.Context, n native.DesktopNotification) ([]native.NotifyResult, []string) {
	mi.mu.Lock()
	sup := mi.sessions
	mi.mu.Unlock()
	if sup == nil {
		return nil, nil
	}

	notifyResults := sup.Notify(ctx, ipc.Notify{Title: n.Title, Message: n.Message, Level: n.Level})

	// Build an explicit set of sessions that answered (by user and session ID)
	// so we don't rely on Capabilities != nil as a proxy for "connected".
	answered := make(map[string]bool, len(notifyResults))
	var results []native.NotifyResult
	for _, r := range notifyResults {
		user := r.User
		if r.Err == "" && r.Readiness == notify.ReadyDND {
			user += " (Do Not Disturb: kept in the notification center)"
		}
		results = append(results, native.NotifyResult{User: user, Err: r.Err})
		answered[r.User] = true
		if r.SessionID != "" {
			answered[r.SessionID] = true
		}
	}

	unreached := unreachedSessions(sup.Sessions(), answered)
	log.Printf("notify-user: %d session(s) answered, %d not reached", len(results), len(unreached))
	return results, unreached
}

// modalUser is the notify-user modal hook (#600): it shows m as a modal
// dialog in every session with a connected helper, waits for each user, and
// lists the signed-in users it couldn't reach. The helpers close their
// dialogs after m.Timeout; ctx ends a little later.
func (mi *MainIntegration) modalUser(ctx context.Context, m native.DesktopModal) ([]native.ModalResult, []string) {
	mi.mu.Lock()
	sup := mi.sessions
	mi.mu.Unlock()
	if sup == nil {
		return nil, nil
	}

	msgResults := sup.ShowMessage(ctx, ipc.ShowMessage{
		Title: m.Title, Message: m.Message, Level: m.Level, Buttons: m.Buttons,
		TimeoutSeconds: max(1, int((m.Timeout+time.Second-1)/time.Second)), // whole seconds, rounded up: 0 would mean no timeout
	})
	answered := make(map[string]bool, len(msgResults))
	results := make([]native.ModalResult, 0, len(msgResults))
	for _, r := range msgResults {
		res := native.ModalResult{User: r.User, Err: r.Err}
		if res.Err == "" {
			a := r.Answer
			res.Outcome, res.Choice, res.AnsweredAt, res.Err = a.Outcome, a.Choice, a.AnsweredAt, a.Error
		}
		results = append(results, res)
		answered[r.User] = true
		if r.SessionID != "" {
			answered[r.SessionID] = true
		}
	}
	unreached := unreachedSessions(sup.Sessions(), answered)
	log.Printf("notify-user: modal: %d session(s) answered, %d not reached", len(results), len(unreached))
	return results, unreached
}

// unreachedSessions lists the sessions not in answered (by user or session
// ID) with why: Sessions() includes both connected helpers (already in
// answered) and sessions whose helper hasn't connected yet (starting,
// failed, etc.).
func unreachedSessions(infos []session.Info, answered map[string]bool) []string {
	var unreached []string
	for _, in := range infos {
		if answered[in.User] || (in.SessionID != "" && answered[in.SessionID]) {
			continue
		}
		why := in.State
		if in.LastError != "" {
			why += ": " + in.LastError
		}
		unreached = append(unreached, fmt.Sprintf("%s (%s)", in.User, why))
	}
	return unreached
}

// sessionNotifier lets file DLP tell the user of one session why a file was
// blocked (#336), through that session's helper.
type sessionNotifier struct{ s session.Service }

func (n sessionNotifier) SessionReadiness(sessionID string) (string, bool) {
	return n.s.SessionReadiness(sessionID)
}

func (n sessionNotifier) NotifySession(ctx context.Context, sessionID, title, body string) error {
	return n.s.NotifySession(ctx, sessionID, ipc.Notify{Title: title, Message: body, Level: ipc.LevelWarning})
}

func (n sessionNotifier) AskOverride(ctx context.Context, sessionID, title, message string, canOverride, canRequest bool) (string, string, error) {
	ans, err := n.s.AskOverride(ctx, sessionID, ipc.AskOverride{Title: title, Message: message, CanOverride: canOverride, CanRequest: canRequest})
	return ans.Choice, ans.Reason, err
}

// exceptionRequester sends a user's exception request (#336) through
// agent_request_dlp_exception, recovering an expired session once.
func (mi *MainIntegration) exceptionRequester(cfg *config.Config, s *dlpsvc.Service) func(context.Context, filedlp.ExceptionRequest) error {
	return func(ctx context.Context, r filedlp.ExceptionRequest) error {
		req := dlpsvc.ExceptionRequest{PolicyID: r.PolicyID, Channel: r.Channel, EventID: r.EventID, User: r.User,
			File: dlpsvc.ExceptionFile{SHA256: r.SHA256, Name: r.FileName}, Justification: r.Justification}
		send := func() error { return s.RequestException(ctx, req) }
		if mi.authSvc == nil {
			return send()
		}
		return mi.authSvc.DoWithAuthRetry(ctx, cfg, send)
	}
}

// maxReportedSessions bounds the sessions in one inventory upload, as in the
// DLP status.
const maxReportedSessions = 100

// sessionReports turns the helpers' state into the inventory's sessions
// (#323), so a device with DLP off still reports notification readiness.
func sessionReports(in []session.Info) []agentsvc.SessionReport {
	if len(in) == 0 {
		return nil
	}
	out := make([]agentsvc.SessionReport, 0, min(len(in), maxReportedSessions))
	for _, s := range in[:min(len(in), maxReportedSessions)] {
		out = append(out, agentsvc.SessionReport{User: s.User, State: s.State, SessionID: s.SessionID, Capabilities: s.Capabilities})
	}
	return out
}

// sessionProxySetter lets the upload proxy set each session's desktop proxy
// through the helpers (Linux, #426); nil when sup can't.
func sessionProxySetter(sup session.Service) uploadproxy.SessionProxySetter {
	sp, ok := sup.(interface {
		SetProxy(ctx context.Context, pacURL string) []session.ProxyResult
	})
	if !ok {
		return nil
	}
	return func(ctx context.Context, pacURL string) []string {
		results := sp.SetProxy(ctx, pacURL)
		reasons := make([]string, 0, len(results))
		for _, r := range results {
			reasons = append(reasons, r.Reason)
		}
		return reasons
	}
}

// discardEvents is the event sink when the evidence queue is unavailable.
type discardEvents struct{}

func (discardEvents) Emit(events.Event) {}

// dlpEventSyncInterval is how often queued DLP evidence is uploaded.
const dlpEventSyncInterval = time.Minute

// startDLPEventSync opens the evidence queue and registers dlp-event-sync.
// Without a queue (nil) DLP still enforces; evidence is just not kept.
func (mi *MainIntegration) startDLPEventSync(sender dlp.EventSender) *store.DLPEventStore {
	q, err := store.NewDLPEventStore(filepath.Join(filepath.Dir(mi.cfg.Path), store.DLPEventsDBName))
	if err != nil {
		log.Printf("Warning: DLP evidence queue unavailable, events will not be kept: %v", err)
		return nil
	}
	mi.dlpEvents = q
	es := dlp.NewEventSync(q, sender)
	err = mi.scheduler.AddTask(&scheduler.Task{
		Name:     "dlp-event-sync",
		Interval: dlpEventSyncInterval,
		Enabled:  true,
		Handler:  dlpEventSyncHandler(es),
	})
	if err != nil {
		log.Printf("Warning: DLP event sync not scheduled: %v", err)
	}
	return q
}

// dlpEventSyncHandler uploads queued DLP evidence, wrapped in DoWithAuthRetry.
func dlpEventSyncHandler(es *dlp.EventSync) scheduler.TaskHandler {
	return func(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
		if authSvc != nil && !authSvc.Healthy() {
			return nil
		}
		upload := func() error { return es.Sync(ctx) }
		if authSvc != nil {
			return authSvc.DoWithAuthRetry(ctx, cfg, upload)
		}
		return upload()
	}
}

// dlpCapabilities reports what each DLP channel can do, from the service's
// view of DLP.
//
// The service has no user session or display, so this is only the fallback
// for when no helper is connected; helpers report the real capability. It
// says why none is: DLP isn't enforcing, no helper has connected yet (the
// sessions list says why), or there is no user session to run one in.
func dlpCapabilities(snap dlp.Snapshot) map[string]string {
	reason := "unsupported:no_user_session"
	if runtime.GOOS == "linux" {
		reason = "unsupported:no_graphical_session"
	}
	switch {
	case snap.State != dlp.StateEnforcing:
		reason = "unsupported:dlp_not_enforcing"
	case len(snap.Sessions) > 0:
		reason = "unsupported:helper_not_connected"
	}
	return map[string]string{policy.ChannelClipboard: reason}
}

// dlpPolicySyncHandler polls for the DLP policy when a poll is due, wrapped in
// DoWithAuthRetry so an expired token recovers once.
func dlpPolicySyncHandler(s *dlp.Syncer) scheduler.TaskHandler {
	return func(ctx context.Context, cfg *config.Config, authSvc *authsvc.Service) error {
		if !s.Due() {
			return nil
		}
		if authSvc != nil && !authSvc.Healthy() {
			log.Printf("Scheduler: auth degraded, skipping dlp-policy-sync until session recovers")
			return nil
		}
		poll := func() error { return s.Sync(ctx) }
		if authSvc != nil {
			return authSvc.DoWithAuthRetry(ctx, cfg, poll)
		}
		return poll()
	}
}

// startTaskManager starts the polling + execution task manager when task
// polling is enabled. Initialization failures are logged but non-fatal.
func (mi *MainIntegration) startTaskManager(ctx context.Context) {
	if !mi.cfg.EnableTaskPolling {
		return
	}

	tm, err := tasksvc.NewTaskManager(mi.cfg)
	if err != nil {
		log.Printf("Warning: Failed to initialize TaskManager: %v", err)
		return
	}

	// Set up token refresher for handling 401 errors
	if mi.authSvc != nil {
		tm.SetTokenRefresher(&authTokenRefresher{authSvc: mi.authSvc, cfg: mi.cfg})
	}

	// Command consent on the device (#581).
	mi.startConsent(tm)

	// Run on a context Stop can cancel (derived from ctx, so cancelling the
	// caller's ctx still stops it), and record when Run returns so Stop can
	// wait for it before closing the task store.
	tmCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	mi.taskManager = tm
	mi.taskManagerCancel = cancel
	mi.taskManagerDone = done
	go func() {
		defer close(done)
		if runErr := runTaskManager(tm, tmCtx); runErr != nil {
			log.Printf("TaskManager stopped with error: %v", runErr)
		}
	}()
	log.Printf("TaskManager started (interval: %v)", mi.cfg.GetTaskPollingInterval())
}

// authTokenRefresher adapts authsvc.Service to tasksvc.TokenRefresher.
type authTokenRefresher struct {
	authSvc *authsvc.Service
	cfg     *config.Config
}

func (r *authTokenRefresher) RefreshToken(ctx context.Context) (string, error) {
	// Recover (refresh→agent-login, breaker-gated) rather than a bare refresh, so
	// task-polling shares the same recovery path and degraded state as every other
	// caller.
	if err := r.authSvc.Recover(ctx, r.cfg); err != nil {
		return "", err
	}
	return r.cfg.GetAccessToken(), nil
}

// Stop gracefully shuts down all services.
func (mi *MainIntegration) Stop() error {
	log.Printf("Stopping SentinelGo main integration...")

	// Stop applying server settings before the components they adjust go.
	mi.unwatchServerConfig()

	// Stop scheduler first (this will stop all tasks)
	mi.scheduler.Stop()

	// Stop task manager: cancel and join its Run goroutine, then close its store
	mi.stopTaskManager()
	mi.stopLocalAdminExpiry()
	// Threat hunting: cancel and checkpoint the scan, stop its workers,
	// flush the event queue (#416).
	mi.stopYARA()

	// Stop DLP and the session helpers, then close the evidence queue
	native.SetDLPPolicySync(nil)
	native.SetPackageSync(nil)
	native.SetAdminPasswordRotator(nil)
	native.SetAgentUninstall(nil)
	native.SetUserNotifier(nil)
	native.SetUserModal(nil)
	agentsvc.SetSessionsSource(nil)
	native.SetMDMEnroller(nil)
	mi.stopMDMOffers()
	native.SetMDMSyncer(nil)
	native.SetMDMUnenroller(nil)
	if mi.dlpManager != nil {
		mi.dlpManager.Stop()
	}
	mi.mu.Lock()
	sup := mi.sessions
	mi.sessions = nil
	mi.mu.Unlock()
	if sup != nil {
		sup.Stop()
	}
	if mi.dlpEvents != nil {
		if err := mi.dlpEvents.Close(); err != nil {
			log.Printf("Warning: Failed to close DLP event store: %v", err)
		}
		mi.dlpEvents = nil
	}

	// Stop audit log service; a server config arriving now must not restart it.
	mi.loggingMu.Lock()
	mi.loggingStopped = true
	if mi.loggingService != nil {
		if err := mi.loggingService.Stop(); err != nil {
			log.Printf("Warning: Failed to stop logging service: %v", err)
		}
	}
	mi.loggingMu.Unlock()

	// Close services store
	if mi.servicesStore != nil {
		if err := mi.servicesStore.Close(); err != nil {
			log.Printf("Warning: Failed to close services store: %v", err)
		}
	}

	// Close software store
	if mi.softwareStore != nil {
		if err := mi.softwareStore.Close(); err != nil {
			log.Printf("Warning: Failed to close software store: %v", err)
		}
	}

	log.Printf("SentinelGo main integration stopped")
	return nil
}

// localAdminCheckInterval is how often time-limited admin grants are
// checked. Each check reads a small file; removal runs only when one is due.
const localAdminCheckInterval = 15 * time.Second

// startLocalAdminExpiry runs the local admin expiry loop: a grant whose end
// time passed (also while the agent was down or the device asleep) loses its
// rights on the device, offline (#388).
func (mi *MainIntegration) startLocalAdminExpiry(ctx context.Context) {
	if mi.cfg.Path == "" {
		return
	}
	m, err := localadmin.ForConfigDir(filepath.Dir(mi.cfg.Path))
	if err != nil {
		log.Printf("Local admin expiry not started: %v", err)
		return
	}
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	mi.localAdminCancel, mi.localAdminDone = cancel, done
	go func() {
		defer close(done)
		m.Run(lctx, localAdminCheckInterval)
	}()
}

func (mi *MainIntegration) stopLocalAdminExpiry() {
	if mi.localAdminCancel == nil {
		return
	}
	mi.localAdminCancel()
	select {
	case <-mi.localAdminDone:
	case <-time.After(taskManagerStopTimeout):
		log.Printf("Warning: local admin expiry did not stop within %v", taskManagerStopTimeout)
	}
	mi.localAdminCancel = nil
}

// stopTaskManager cancels the TaskManager's Run goroutine, waits (bounded by
// taskManagerStopTimeout) for it to return, and only then closes the task
// manager, so no poll or execution touches the task store after it is closed.
// Safe to call more than once, and when the task manager was never started.
func (mi *MainIntegration) stopTaskManager() {
	if mi.taskManager == nil {
		return
	}
	if mi.taskManagerCancel != nil {
		mi.taskManagerCancel()
	}
	if mi.taskManagerDone != nil {
		select {
		case <-mi.taskManagerDone:
		case <-time.After(taskManagerStopTimeout):
			log.Printf("Warning: TaskManager did not stop within %v; closing its store anyway", taskManagerStopTimeout)
		}
	}
	if err := mi.taskManager.Close(); err != nil {
		log.Printf("Warning: Failed to close task manager: %v", err)
	}
}

// GetStatus returns status of all components.
func (mi *MainIntegration) GetStatus() map[string]interface{} {
	status := make(map[string]interface{})

	// Scheduler status
	status["scheduler"] = mi.scheduler.GetTaskStatus()

	// Authentication status
	if mi.authSvc != nil {
		status["authentication"] = mi.authSvc.Status()
	}

	// Logging status
	mi.loggingMu.Lock()
	if mi.loggingService != nil {
		status["logging"] = mi.loggingService.GetStatistics()
	}
	mi.loggingMu.Unlock()

	// DLP status
	if mi.dlpManager != nil {
		status["dlp"] = string(mi.dlpManager.State())
	}

	return status
}
