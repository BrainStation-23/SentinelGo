package packages

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"sentinelgo/internal/service/aitools"
)

// Timing of the package-sync scheduler task.
const (
	// TickInterval is how often the scheduler calls Tick. Each tick polls
	// the settings, so a change in the console is picked up within it.
	TickInterval = 15 * time.Minute
	// collectInterval is how often packages are collected unless SetInterval
	// says otherwise (the server's packages_sync_interval, #721).
	collectInterval = 6 * time.Hour
	// tickSlack makes a collection due on the tick that lands on its
	// interval rather than the one after: the last run started a moment
	// after its own tick.
	tickSlack = time.Minute
	// resumeInterval is how soon a project scan pass that didn't fit in
	// one run continues.
	resumeInterval = TickInterval
	// resendInterval forces an upload of an unchanged inventory, so the
	// server's view recovers from a lost upload or a database fix.
	resendInterval = 24 * time.Hour
	// firstCollectSpread spreads the first collection after a start over
	// this window, so a fleet updating at once doesn't scan at once.
	firstCollectSpread = 30 * time.Minute
)

// ErrBusy is returned when another collection is running.
var ErrBusy = errors.New("package sync already running")

// SettingsFetcher polls the server's settings (Client.FetchSettings).
type SettingsFetcher interface {
	FetchSettings(ctx context.Context, knownVersion string) (Settings, bool, error)
}

// Collection is what one collection run found.
type Collection struct {
	Packages []Package
	// Complete is false when part of the inventory couldn't be read, so it
	// must not retire packages the run didn't see.
	Complete bool
	// Tools are the MCP servers and agent skills (#740, #741), and
	// ToolsComplete is Complete for them.
	Tools         []aitools.Item
	ToolsComplete bool
	// More is true when a project scan pass has work left for the next run.
	More bool
}

// Collector collects the inventory a run reports.
type Collector func(ctx context.Context, s Settings) Collection

// DefaultCollector collects global installs and, when the settings turn
// project scanning on, the lockfiles under the project roots; and the MCP
// servers and agent skills in the same places when the server wants them.
func DefaultCollector() Collector {
	projects := newProjectScanner()
	return func(ctx context.Context, s Settings) Collection {
		c := Collection{Complete: true, ToolsComplete: true}
		if s.Enabled {
			c.Packages, c.Complete = CollectGlobal(ctx, s.Accepts)
		}
		if s.AITools {
			c.Tools, c.ToolsComplete = CollectTools(ctx)
		}
		if !s.ProjectScan {
			projects.reset()
			return c
		}
		proj, complete, more := projects.run(ctx, s)
		c.Packages = append(c.Packages, proj...)
		c.Tools = append(c.Tools, projects.foundTools()...)
		c.Complete, c.ToolsComplete, c.More = c.Complete && complete, c.ToolsComplete && complete, more
		return c
	}
}

// Retrier runs one server call, recovering an expired session once
// (auth.Service.DoWithAuthRetry in production).
type Retrier func(ctx context.Context, fn func() error) error

// Result describes one sync.
type Result struct {
	// Enabled is false when the server has package inventory turned off.
	Enabled bool
	// Packages is the number of packages collected.
	Packages int
	// ToolsEnabled is false when the server doesn't collect MCP servers and
	// agent skills; Tools is how many were found.
	ToolsEnabled bool
	Tools        int
	// Parts is the number of uploads; 0 when nothing was sent.
	Parts int
	// Unchanged is true when the inventory matched the last upload.
	Unchanged bool
	// Complete is false when part of the inventory couldn't be read.
	Complete bool
}

// Syncer keeps the device's package inventory on the server: it polls the
// settings, collects when due and uploads what changed.
type Syncer struct {
	fetch   SettingsFetcher
	enqueue Enqueuer
	collect Collector
	retry   Retrier
	now     func() time.Time
	// interval is how often to collect, read on every tick so a changed
	// setting applies to the collection already waiting.
	interval func() time.Duration

	running atomic.Bool

	mu       sync.Mutex
	settings Settings
	known    bool // settings were fetched at least once
	// nextCollect is a set time for the next collection: the first one after
	// a start, or the rest of an unfinished project scan. Zero means one
	// interval after lastCollect.
	nextCollect time.Time
	lastCollect time.Time
	lastHash    string
	lastSent    time.Time
	// The same for MCP servers and agent skills. tools nil sends none.
	tools         ToolEnqueuer
	lastToolsHash string
	lastToolsSent time.Time
}

// ToolEnqueuer sends one upload of MCP servers and agent skills
// (Client.EnqueueTools).
type ToolEnqueuer interface {
	EnqueueTools(ctx context.Context, u ToolUpload) error
}

// SetToolEnqueuer turns on reporting MCP servers and agent skills when the
// server asks for them; call it before the first Tick.
func (s *Syncer) SetToolEnqueuer(e ToolEnqueuer) { s.tools = e }

// NewSyncer returns a Syncer. collect nil means DefaultCollector; retry nil
// calls fn directly.
func NewSyncer(fetch SettingsFetcher, enqueue Enqueuer, collect Collector, retry Retrier) *Syncer {
	if collect == nil {
		collect = DefaultCollector()
	}
	if retry == nil {
		retry = func(_ context.Context, fn func() error) error { return fn() }
	}
	s := &Syncer{fetch: fetch, enqueue: enqueue, collect: collect, retry: retry, now: time.Now,
		interval: func() time.Duration { return collectInterval }}
	s.nextCollect = s.now().Add(randDuration(firstCollectSpread))
	return s
}

// SetInterval makes get the collection interval; call it before the first
// Tick. get may return a different value each time.
func (s *Syncer) SetInterval(get func() time.Duration) { s.interval = get }

// dueLocked reports whether a collection is due. s.mu is held.
func (s *Syncer) dueLocked() bool {
	if !s.nextCollect.IsZero() {
		return !s.now().Before(s.nextCollect)
	}
	return !s.now().Before(s.lastCollect.Add(s.interval() - tickSlack))
}

// Tick is the scheduler task: poll the settings, then collect and upload if
// a collection is due or the settings changed. A failed settings poll keeps
// the last settings.
func (s *Syncer) Tick(ctx context.Context) error {
	changed, pollErr := s.pollSettings(ctx)
	s.mu.Lock()
	settings, known := s.settings, s.known
	due := changed || s.dueLocked()
	s.mu.Unlock()
	if !known || !settings.collects() || !due {
		return pollErr
	}
	_, err := s.run(ctx, settings, false)
	if errors.Is(err, ErrBusy) {
		err = nil // the running sync covers this tick
	}
	return errors.Join(pollErr, err)
}

// SyncNow is the sync-packages task: fetch the settings, collect and upload
// a full inventory even if it hasn't changed.
func (s *Syncer) SyncNow(ctx context.Context) (Result, error) {
	if _, err := s.pollSettings(ctx); err != nil {
		s.mu.Lock()
		known := s.known
		s.mu.Unlock()
		if !known {
			return Result{}, fmt.Errorf("fetch package settings: %w", err)
		}
		log.Printf("[packages] settings poll failed, using the last settings: %v", err)
	}
	s.mu.Lock()
	settings := s.settings
	s.mu.Unlock()
	if !settings.collects() {
		return Result{}, nil
	}
	return s.run(ctx, settings, true)
}

// pollSettings fetches the settings and reports whether they changed.
func (s *Syncer) pollSettings(ctx context.Context) (changed bool, err error) {
	s.mu.Lock()
	known := s.settings.Version
	s.mu.Unlock()
	var got Settings
	err = s.retry(ctx, func() error {
		var ferr error
		got, changed, ferr = s.fetch.FetchSettings(ctx, known)
		return ferr
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		return false, fmt.Errorf("fetch package settings: %w", err)
	}
	// With no known version the server always answers changed, so the
	// first successful poll always sets the settings.
	s.known = true
	if changed {
		got.AITools = got.AITools && s.tools != nil
		if got.Enabled != s.settings.Enabled || got.ProjectScan != s.settings.ProjectScan || got.AITools != s.settings.AITools ||
			!slices.Equal(got.Ecosystems, s.settings.Ecosystems) {
			log.Printf("[packages] settings: enabled=%v project_scan=%v ecosystems=%v ai_tools=%v",
				got.Enabled, got.ProjectScan, got.Ecosystems, got.AITools)
		}
		s.settings = got
	}
	return changed, nil
}

// run collects and uploads. force uploads even an unchanged inventory.
func (s *Syncer) run(ctx context.Context, settings Settings, force bool) (Result, error) {
	if !s.running.CompareAndSwap(false, true) {
		return Result{}, ErrBusy
	}
	defer s.running.Store(false)

	started := s.now()
	c := s.collect(ctx, settings)
	s.mu.Lock()
	s.lastCollect, s.nextCollect = started, time.Time{}
	if c.More {
		s.nextCollect = s.now().Add(resumeInterval)
	}
	s.mu.Unlock()

	res := Result{Enabled: settings.Enabled, ToolsEnabled: settings.AITools, Complete: true}
	var pkgErr, toolErr error
	if settings.Enabled {
		pkgErr = s.uploadPackages(ctx, settings, c, force, &res)
	}
	if settings.AITools {
		toolErr = s.uploadTools(ctx, c, force, &res)
	}
	return res, errors.Join(pkgErr, toolErr)
}

func (s *Syncer) uploadPackages(ctx context.Context, settings Settings, c Collection, force bool, res *Result) error {
	complete := c.Complete
	// Never send an ecosystem the server doesn't accept: it would reject the
	// row, and a rejected row stops the full snapshot from retiring packages.
	pkgs, invalid := normalize(settings.accepted(c.Packages))
	if invalid > 0 {
		log.Printf("[packages] skipped %d packages the server would reject (empty or over-long fields)", invalid)
	}
	res.Packages, res.Complete = len(pkgs), complete

	hash := hashItems(pkgs, complete)
	s.mu.Lock()
	unchanged := hash == s.lastHash && s.now().Before(s.lastSent.Add(resendInterval))
	s.mu.Unlock()

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if (unchanged && !force) || (!complete && len(pkgs) == 0) {
		res.Unchanged = unchanged
		return nil
	}

	sentAt := s.now()
	err := s.retry(ctx, func() error {
		n, serr := send(ctx, s.enqueue, pkgs, complete)
		res.Parts = n
		return serr
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.lastHash, s.lastSent = hash, sentAt
	s.mu.Unlock()
	log.Printf("[packages] uploaded %d packages in %d part(s) (complete=%v)", res.Packages, res.Parts, complete)
	return nil
}

// uploadTools uploads the MCP servers and agent skills when they changed.
func (s *Syncer) uploadTools(ctx context.Context, c Collection, force bool, res *Result) error {
	items := aitools.Normalize(c.Tools)
	res.Tools = len(items)
	res.Complete = res.Complete && c.ToolsComplete

	hash := hashItems(items, c.ToolsComplete)
	s.mu.Lock()
	unchanged := hash == s.lastToolsHash && s.now().Before(s.lastToolsSent.Add(resendInterval))
	s.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if (unchanged && !force) || (!c.ToolsComplete && len(items) == 0) {
		return nil
	}

	sentAt := s.now()
	parts := 0
	err := s.retry(ctx, func() error {
		var serr error
		parts, serr = sendTools(ctx, s.tools, items, c.ToolsComplete)
		return serr
	})
	if err != nil {
		return fmt.Errorf("MCP servers and agent skills: %w", err)
	}
	s.mu.Lock()
	s.lastToolsHash, s.lastToolsSent = hash, sentAt
	s.mu.Unlock()
	log.Printf("[packages] uploaded %d MCP servers and agent skills in %d part(s) (complete=%v)", len(items), parts, c.ToolsComplete)
	return nil
}

// hashItems fingerprints a normalized (sorted) inventory.
func hashItems[T any](items []T, complete bool) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	_ = enc.Encode(complete)
	for _, p := range items {
		_ = enc.Encode(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// randDuration returns a random duration in [0, max).
func randDuration(maxD time.Duration) time.Duration {
	if maxD <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxD)))
	if err != nil {
		return maxD / 2
	}
	return time.Duration(n.Int64())
}
