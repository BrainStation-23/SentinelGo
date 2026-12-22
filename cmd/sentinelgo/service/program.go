package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"sentinelgo/internal"
	"sentinelgo/internal/config"
	"sentinelgo/internal/emergencylog"
	"sentinelgo/internal/enrollment"
	"sentinelgo/internal/lockfile"
	mdmpkg "sentinelgo/internal/osinfo/mdm"
	"sentinelgo/internal/osinfo/shared"
	systempkg "sentinelgo/internal/osinfo/system"
	"sentinelgo/internal/sanitize"
)

// lockName is the process lock shared by the service and -run (see
// lockfile.AgentLockName).
const lockName = lockfile.AgentLockName

// newProcessLock returns the agent's process lock. Tests replace it to use a
// temporary path.
var newProcessLock = func() *lockfile.LockFile { return lockfile.NewLockFile(lockName) }

// Service-specific exit codes reported to the platform service manager when
// Start fails. On Windows `sc query SentinelGo` shows them as
// SERVICE_EXIT_CODE. Documented in docs/06-service-module.md.
const (
	ExitAlreadyRunning uint32 = 2 // another agent holds the process lock
	ExitLockError      uint32 = 3 // the lock file couldn't be opened or locked
	ExitConfigInvalid  uint32 = 4 // config failed to load or validate
	ExitStartupFailed  uint32 = 5 // any other startup failure (scheduler, audit logs, ...)
)

var (
	errConfigLoad  = errors.New("failed to load config")
	errProcessLock = errors.New("failed to acquire process lock")
)

// StartExitCode maps an error from Program.Start to its service exit code.
func StartExitCode(err error) uint32 {
	switch {
	case errors.Is(err, lockfile.ErrAlreadyRunning):
		return ExitAlreadyRunning
	case errors.Is(err, errProcessLock):
		return ExitLockError
	case errors.Is(err, errConfigLoad), errors.Is(err, internal.ErrConfigInvalid):
		return ExitConfigInvalid
	default:
		return ExitStartupFailed
	}
}

// acquireProcessLock takes the agent's process lock. The error wraps
// lockfile.ErrAlreadyRunning when another agent holds it, and errProcessLock
// when the lock file is unusable.
func acquireProcessLock() (*lockfile.LockFile, error) {
	lf := newProcessLock()
	err := lf.TryAcquire()
	switch {
	case err == nil:
		return lf, nil
	case errors.Is(err, lockfile.ErrAlreadyRunning):
		return nil, fmt.Errorf("%w (lock %s); stop it first with 'sentinelgo -stop'", err, lf.Path())
	case errors.Is(err, fs.ErrPermission):
		// The lock directory is restricted to SYSTEM/Administrators (root on
		// Linux and macOS), as is config.json next to it.
		return nil, fmt.Errorf("%w: %w; run as Administrator or root", errProcessLock, err)
	default:
		return nil, fmt.Errorf("%w: %w", errProcessLock, err)
	}
}

// Program implements the service start/stop lifecycle. It is constructed in
// main and passed to NewAgentService.
type Program struct {
	Cfg      *config.Config
	lockFile *lockfile.LockFile
	cancel   context.CancelFunc

	mu              sync.Mutex // guards mainIntegration, started late after first-boot enrollment
	mainIntegration *internal.MainIntegration
	enrollWG        sync.WaitGroup
	// connect asks the signed-in user before a self-service enrollment
	// connects (#631); set in Start.
	connect *firstConnect
}

// First-boot enrollment (#351). Vars so tests can stub them.
var (
	// enroll exchanges an enrollment token for agent credentials.
	enroll = enrollment.Enroll
	// enrollIdentity is what the backend checks the token against.
	enrollIdentity = func() enrollment.Identity {
		return enrollment.HostIdentity(identityFromMDM(systempkg.GetSerialNumber(), mdmpkg.Collect("")))
	}
	// enrollRetry is the wait before enrollment attempt n+1 (n >= 1).
	enrollRetry = func(n int) time.Duration {
		return min(30*time.Second<<min(n-1, 5), 15*time.Minute)
	}
	// tokenMayArriveLater is enrollment.TokenMayArriveLater.
	tokenMayArriveLater = enrollment.TokenMayArriveLater
	// exitProcess ends a service whose start after enrollment failed, so the
	// service manager restarts it instead of it running without an agent.
	exitProcess = os.Exit
)

// identityFromMDM builds the enrollment identity from the system serial and
// the same MDM collector the inventory's mdm.identity uses: the provisioning
// UDID on macOS, the OMA-DM DeviceID and SMBIOS UUID on Windows (#398). The
// collector leaves fields it doesn't have on an OS empty.
func identityFromMDM(serial string, info *shared.MDMInfo) enrollment.Identity {
	id := enrollment.Identity{Serial: serial}
	if info == nil {
		return id
	}
	id.ProvisioningUDID = info.Identity.ProvisioningUDID
	id.OMADMDeviceID = info.Identity.OMADMDeviceID
	id.SMBIOSUUID = info.Identity.SMBIOSUUID
	if info.Identity.Serial != "" {
		id.Serial = info.Identity.Serial
	}
	return id
}

// NewProgram constructs a Program for the given config.
func NewProgram(cfg *config.Config) *Program {
	return &Program{Cfg: cfg}
}

// Start is called by the platform service manager to begin the agent.
func (p *Program) Start(_ AgentService) error {
	if err := logger.Info("Starting SentinelGo service"); err != nil {
		fmt.Printf("Warning: failed to log start message: %v\n", err)
	}

	if p.Cfg == nil {
		var err error
		p.Cfg, err = config.Load("")
		if err != nil {
			log.Printf("FATAL: Failed to load config: %v", err)
			return fmt.Errorf("%w: %w", errConfigLoad, err)
		}
	}

	version := agentVersion
	if version == "" {
		version = config.Version
	}
	if version == "" {
		version = "unknown"
	}

	// Point the emergency log at the runtime directory now, so a lock failure
	// is recorded too (MainIntegration.Start repeats this; it is idempotent).
	if err := emergencylog.Init(filepath.Dir(p.Cfg.Path)); err != nil {
		log.Printf("Warning: emergency log init failed (events echo to log only): %v", err)
	}
	if moved := p.Cfg.UntrustedMovedTo; moved != "" {
		// Windows has no service log file: the event log is where an
		// administrator sees that the agent started unconfigured, and why.
		// config.Load has written it to the emergency log already.
		msg := fmt.Sprintf("config.json wasn't written by the agent or an administrator, so it was ignored and moved to %s; the agent starts unconfigured", moved)
		if err := logger.Errorf("%s", msg); err != nil {
			log.Printf("Warning: %s (event log: %v)", msg, err)
		}
	}

	lf, err := acquireProcessLock()
	if err != nil {
		emergencylog.Record("startup", "process lock not acquired (this is v%s): %v", sanitize.ForLog(version), err)
		return err
	}
	p.lockFile = lf

	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.connect = newFirstConnect(ctx)

	// A generic package has no config.json: enroll with a token first. With
	// no token yet where one can still arrive (the MDM can install the
	// package before the profile that carries it), or a failed exchange,
	// keep the service up and retry instead of exiting into a restart loop.
	// With no token where none will come, start as before: config
	// validation fails and the service exits with ExitConfigInvalid.
	//
	// This attempt never asks the first-connect question (#631): Start must
	// return promptly, and the user may take minutes. A self-service code
	// that needs it goes to the background at once and is asked there.
	if enrollment.Needed(p.Cfg) {
		if err := p.tryEnroll(ctx, false); err != nil && (tokenMayArriveLater || !errors.Is(err, enrollment.ErrNoToken)) {
			log.Printf("First-boot enrollment: %s; retrying in the background", sanitize.ForLog(err.Error()))
			emergencylog.Record("startup", "waiting for first-boot enrollment: %v", err)
			p.enrollWG.Add(1)
			go p.enrollThenStart(ctx, errors.Is(err, enrollment.ErrNotConfirmed))
			return nil
		}
	}
	return p.startIntegration(ctx)
}

// tryEnroll makes one first-boot enrollment attempt. Its network steps are
// bounded by enrollment.Enroll. With ask, a self-service code first asks the
// signed-in user (#631), which waits for them up to its own limit; without,
// it stops at ErrNotConfirmed.
func (p *Program) tryEnroll(ctx context.Context, ask bool) error {
	var confirm enrollment.Confirm
	if ask && p.connect != nil {
		confirm = p.connect.confirm
	}
	if err := enroll(ctx, p.Cfg, enrollIdentity(), confirm); err != nil {
		if errors.Is(err, enrollment.ErrDeclined) {
			// Visible to an administrator, like the enrollment itself.
			if lerr := logger.Info(sanitize.ForLog("First-boot enrollment: " + err.Error())); lerr != nil {
				log.Printf("First-boot enrollment: system log: %v", lerr)
			}
		}
		return err
	}
	log.Printf("First-boot enrollment: enrolled as agent %s", sanitize.ForLog(p.Cfg.AgentID))
	// Where it enrolled, also in the system log: a tag or file name isn't
	// covered by the package's signature, so the server it named, and the
	// organization a broker verified for it (#632), must be visible to an
	// administrator (#612).
	msg := fmt.Sprintf("Enrolled as agent %s with %s (token from %s", p.Cfg.AgentID, sanitize.URLForLog(p.Cfg.SupabaseURL), p.Cfg.EnrolledVia)
	if p.Cfg.ConsoleURL != "" {
		msg += ", console " + sanitize.URLForLog(p.Cfg.ConsoleURL)
	}
	if p.Cfg.ConsoleOrg != "" {
		msg += ", verified for " + p.Cfg.ConsoleOrg
	}
	if err := logger.Info(sanitize.ForLog(msg + ")")); err != nil {
		log.Printf("First-boot enrollment: system log: %v", err)
	}
	return nil
}

// enrollThenStart retries enrollment with backoff until it succeeds or the
// service stops, then starts the agent. askNow skips the first wait: a code
// is waiting for the signed-in user's answer (#631), so ask at once.
func (p *Program) enrollThenStart(ctx context.Context, askNow bool) {
	defer p.enrollWG.Done()
	var lastLogged string
	for n := 1; ; n++ {
		wait := enrollRetry(n)
		if n == 1 && askNow {
			wait = 0
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		err := p.tryEnroll(ctx, true)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		// A refused token is skipped until it changes (enrollment.Enroll),
		// so the same refusal comes back every tick: log it once.
		if msg := err.Error(); n == 1 || (errors.Is(err, enrollment.ErrRejected) && msg != lastLogged) {
			log.Printf("First-boot enrollment: %s", sanitize.ForLog(msg))
			lastLogged = msg
		}
	}
	if err := p.startIntegration(ctx); err != nil {
		emergencylog.Record("startup", "start after first-boot enrollment failed: %v", err)
		exitProcess(int(StartExitCode(err)))
	}
}

// startIntegration starts the agent proper.
func (p *Program) startIntegration(ctx context.Context) error {
	// The agent runs its own session helpers; end the ones that asked the
	// first-connect question (#631).
	if p.connect != nil {
		p.connect.stop()
	}
	mi := internal.NewMainIntegration(p.Cfg)
	p.mu.Lock()
	p.mainIntegration = mi
	p.mu.Unlock()

	// Run startup synchronously so an initialization failure (config validation,
	// logging service init, scheduler start) propagates to the service manager,
	// which then marks the service failed and applies its restart policy —
	// instead of the previous behaviour where the service reported "running"
	// while the agent was actually dead. Start kicks off the long-running loops
	// in their own goroutines and returns promptly.
	if err := mi.Start(ctx); err != nil {
		log.Printf("FATAL: main integration failed to start: %v", err)
		// Release the lock we just acquired so a restart in this process (or a
		// -run) isn't refused while this failed start is still unwinding.
		if relErr := p.lockFile.Release(); relErr != nil {
			log.Printf("Warning: failed to release lock after failed start: %v", relErr)
		}
		p.lockFile = nil
		p.cancel()
		return fmt.Errorf("main integration failed to start: %w", err)
	}

	return nil
}

// Stop is called by the platform service manager to shut the agent down.
func (p *Program) Stop(_ AgentService) error {
	if err := logger.Info("Stopping SentinelGo service"); err != nil {
		fmt.Printf("Warning: failed to log stop message: %v\n", err)
	}

	if p.cancel != nil {
		p.cancel()
	}
	p.enrollWG.Wait() // a pending first-boot enrollment ends with the context
	if p.connect != nil {
		p.connect.stop()
	}

	p.mu.Lock()
	mi := p.mainIntegration
	p.mu.Unlock()
	if mi != nil {
		if err := mi.Stop(); err != nil {
			log.Printf("Warning: Failed to stop main integration: %v", err)
		}
	}

	if p.lockFile != nil {
		if err := p.lockFile.Release(); err != nil {
			if err := logger.Errorf("Failed to release process lock: %v", err); err != nil {
				fmt.Printf("Warning: failed to log error: %v\n", err)
			}
		} else {
			if err := logger.Info("Released process lock"); err != nil {
				fmt.Printf("Warning: failed to log info: %v\n", err)
			}
		}
	}

	return nil
}
