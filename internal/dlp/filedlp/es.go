package filedlp

// Blocking on macOS with Endpoint Security (#694, layer 3 of #332). This
// file holds what doesn't touch the OS, so it is tested on every host; the
// client itself (purego, libEndpointSecurity) is in es_darwin.go.
//
// macOS holds a file being created, cloned or copied onto a monitored
// volume (AUTH_CREATE, AUTH_CLONE, AUTH_COPYFILE, selected by inverted
// target-path muting) until the agent answers. The rules are the Linux
// hook's (permGate): every held event gets exactly one answer; a timer
// answers allow before ES's own deadline, since a client that misses it is
// killed by macOS, and the agent with it; overload and Stop answer allow.
//
// What is judged mirrors Linux: a clone or copyfile by its source, which ES
// names; a new file created by a copy program (cp, ditto, rsync, Finder) by
// the files that program has open for reading. Overwrites in place, and
// files written by other programs, are left to the after-write path.
//
// Until the measurement gate in #694 has passed on a test Mac, the client
// runs only where the local switch file ESSwitchFile asks for it: "observe"
// decides every event without acting (answers allow, counts would_block and
// the answer times), "enforce" blocks.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ESSwitchFile, in the config directory, turns the macOS Endpoint Security
// client on (#694): its content is "observe" (the default for anything
// else) or "enforce". Without it the client doesn't run and the status says
// unavailable:not_enabled.
const ESSwitchFile = "dlp-endpoint-security"

// esMode is what the local switch asks for.
type esMode int

const (
	esOff esMode = iota
	esObserve
	esEnforce
)

func (m esMode) String() string {
	switch m {
	case esObserve:
		return "observe"
	case esEnforce:
		return "enforce"
	default:
		return "off"
	}
}

// readESMode reads the switch in dir.
func readESMode(dir string) esMode {
	if dir == "" {
		return esOff
	}
	b, err := os.ReadFile(filepath.Join(dir, ESSwitchFile)) // #nosec G304 -- our own config directory
	if err != nil {
		return esOff
	}
	if strings.TrimSpace(string(b)) == "enforce" {
		return esEnforce
	}
	return esObserve
}

// Endpoint Security failure reasons, as reported in files.blocking.state
// (unavailable:<reason>), from the contract on #693.
const (
	esReasonNotEntitled   = "entitlement_missing"
	esReasonNoFDA         = "fda_missing"
	esReasonNotRoot       = "not_root"
	esReasonTooMany       = "too_many_clients"
	esReasonError         = "es_error"
	esReasonTooOld        = "macos_too_old" // no target-path muting before macOS 13
	esReasonNotEnabled    = "not_enabled"   // no ESSwitchFile
	esReasonObserveOnly   = "observe_only"  // running, but never blocks
	esReasonCrashLoop     = "crash_loop"    // see esGuard
	esNewClientSuccess    = 0
	esNewClientNotEntitle = 3
	esNewClientNotPermit  = 4
	esNewClientNotPriv    = 5
	esNewClientTooMany    = 6
)

// esClientReason is the reason for an es_new_client result.
func esClientReason(result int) string {
	switch result {
	case esNewClientNotEntitle:
		return esReasonNotEntitled
	case esNewClientNotPermit:
		return esReasonNoFDA
	case esNewClientNotPriv:
		return esReasonNotRoot
	case esNewClientTooMany:
		return esReasonTooMany
	default:
		return esReasonError
	}
}

// esRetryable reports whether a failed start is worth trying again without
// a restart: Full Disk Access may be granted later (#693's contract asks for
// that), another client may go away, the crash guard's window may pass or
// its switch be written again (the guard refuses without counting). A
// missing entitlement, root or macOS version needs a new binary or a restart.
func esRetryable(reason string) bool {
	switch reason {
	case esReasonNoFDA, esReasonTooMany, esReasonError, esReasonCrashLoop:
		return true
	default:
		return false
	}
}

// esKind is what an event is about to do.
type esKind uint8

const (
	esCreate   esKind = iota + 1 // AUTH_CREATE
	esClone                      // AUTH_CLONE
	esCopyfile                   // AUTH_COPYFILE
)

// esEvent is one held authorization, copied out of the ES message on ES's
// thread (nothing in it points into the message).
type esEvent struct {
	Kind esKind
	// Target is the file to be created, or the clone's or copy's
	// destination; empty when ES truncated a path.
	Target string
	// Existing: the target exists already (an overwrite).
	Existing bool
	// Source is a clone's or copy's source, with its device and inode.
	Source               string
	SourceDev, SourceIno uint64
	PID                  int
	UID                  uint32
	Exe                  string
	Platform             bool // an Apple platform binary
	// Remaining is the time left before ES's deadline when it was read.
	Remaining time.Duration
}

// esClient is the ES client as the hook sees it (a seam: tests fake it).
type esClient interface {
	// setTargets selects the events: only those whose target is under one
	// of the prefixes are delivered.
	setTargets(prefixes []string) error
	// subscribe starts delivery.
	subscribe() error
	// respond answers held event id; called exactly once per id.
	respond(id int, allow bool)
	// close unsubscribes and deletes the client. Everything held must have
	// been answered.
	close()
}

// Answer timing.
const (
	esMinWait      = 200 * time.Millisecond // a scan_timeout_ms below this is raised to it
	esMaxWait      = 10 * time.Second       // the longest an event is held
	esMinMargin    = 200 * time.Millisecond // answered at least this long before ES's deadline
	esMaxMargin    = 5 * time.Second
	esMinUsefulWin = 50 * time.Millisecond // less than this left: answered at once
	esMaxPending   = 64                    // events held at once; more are allowed at once
	esLatencyRing  = 1024                  // answer times kept for the p99
)

// esPolicyWait is how long the policy lets a decision take.
func esPolicyWait(scanTimeoutMs int) time.Duration {
	return min(max(time.Duration(scanTimeoutMs)*time.Millisecond, esMinWait), esMaxWait)
}

// esAnswerWait is how long an event may be held: the policy's wait, but
// always a margin (a quarter of what is left, within esMinMargin and
// esMaxMargin) before ES's deadline. Zero means answer at once.
func esAnswerWait(policyWait, remaining time.Duration) time.Duration {
	margin := min(max(remaining/4, esMinMargin), esMaxMargin)
	w := min(policyWait, remaining-margin)
	if w < esMinUsefulWin {
		return 0
	}
	return w
}

// macCopyPrograms are Apple's copy tools and file managers, by executable
// name; only platform binaries count (they sit in SIP-protected system
// folders, so the name can't be borrowed). Like copyPrograms on Linux: they
// hold the source open while they create the copy.
var macCopyPrograms = map[string]bool{
	"cp": true, "mv": true, "ditto": true, "rsync": true, "openrsync": true, "tar": true, "bsdtar": true,
	"pax": true, "dd": true, "install": true, "Finder": true, "DesktopServicesHelper": true,
}

// isMacCopyProgram reports whether an event's process is one of them.
func isMacCopyProgram(ev esEvent) bool {
	return ev.Platform && macCopyPrograms[path.Base(ev.Exe)]
}

// macSystemPrefixes are never user data on macOS: a copy program's open
// files there (frameworks, caches, locale data) are skipped as sources.
var macSystemPrefixes = []string{
	"/System/", "/usr/", "/bin/", "/sbin/", "/dev/", "/private/var/db/", "/private/var/folders/",
	"/Library/Caches/", "/Library/Preferences/", "/opt/sentinelgo/", "/Applications/",
}

// macCandidatePath reports whether an open file's path may be user data.
func macCandidatePath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, s := range macSystemPrefixes {
		if strings.HasPrefix(p, s) {
			return false
		}
	}
	return true
}

// esTargetPrefix is how a mount point is selected: the folder with a
// trailing slash, so /Volumes/USB doesn't also select /Volumes/USB2.
func esTargetPrefix(mount string) string {
	return strings.TrimSuffix(mount, "/") + "/"
}

// esHook answers the events of one client.
type esHook struct {
	client esClient
	gate   *permGate
	mode   esMode
	// relevant is set before subscribe: false answers allow at once.
	relevant func(ev esEvent) bool
	// judge decides one event: true blocks. observe asks for a decision
	// without effects.
	judge func(ctx context.Context, ev esEvent, observe bool) bool
	// wait is the policy's wait for decisions.
	wait atomic.Int64

	started    sync.Map // id → time.Time the event was read
	wouldBlock atomic.Uint64
	lat        latencies
}

func newESHook(mode esMode, relevant func(esEvent) bool, judge func(context.Context, esEvent, bool) bool) *esHook {
	h := &esHook{mode: mode, relevant: relevant, judge: judge}
	h.wait.Store(int64(esPolicyWait(0)))
	h.gate = newPermGate(esMaxPending, func(id int, allow bool) {
		if t, ok := h.started.LoadAndDelete(id); ok {
			h.lat.add(time.Since(t.(time.Time)))
		}
		h.client.respond(id, allow)
	})
	return h
}

// setPolicyWait applies a policy's scan_timeout_ms.
func (h *esHook) setPolicyWait(scanTimeoutMs int) {
	h.wait.Store(int64(esPolicyWait(scanTimeoutMs)))
}

// handle is called on ES's thread for every delivered event: nothing in it
// waits. A relevant event goes to the gate, which decides it in its own
// goroutine under a timer.
func (h *esHook) handle(id int, ev esEvent) {
	h.started.Store(id, time.Now())
	if !h.relevant(ev) {
		h.gate.allowNow(id)
		return
	}
	wait := esAnswerWait(time.Duration(h.wait.Load()), ev.Remaining)
	if wait == 0 {
		h.gate.allowNow(id)
		return
	}
	observe := h.mode != esEnforce
	h.gate.submit(id, wait, false, func(ctx context.Context) bool {
		block := h.judge(ctx, ev, observe)
		if observe {
			if block {
				h.wouldBlock.Add(1)
			}
			return false
		}
		return block
	})
}

// stop answers everything held with allow; later events are allowed at once.
func (h *esHook) stop() {
	h.gate.stop()
}

// health fills in the hook's counters and measurements.
func (h *esHook) health(b *BlockingHealth) {
	b.PermStats = h.gate.stats()
	b.AnswerP99Ms, b.AnswerMaxMs = h.lat.p99Max()
	b.WouldBlock = h.wouldBlock.Load()
}

// latencies keeps the last answer times, for the p99, and the longest.
type latencies struct {
	mu   sync.Mutex
	ring [esLatencyRing]time.Duration
	n    int
	max  time.Duration
}

func (l *latencies) add(d time.Duration) {
	l.mu.Lock()
	l.ring[l.n%esLatencyRing] = d
	l.n++
	l.max = max(l.max, d)
	l.mu.Unlock()
}

// p99Max returns the 99th percentile of the kept answer times and the
// longest ever, in milliseconds; zeros before any answer.
func (l *latencies) p99Max() (int64, int64) {
	l.mu.Lock()
	n := min(l.n, esLatencyRing)
	kept := slices.Clone(l.ring[:n])
	longest := l.max
	l.mu.Unlock()
	if n == 0 {
		return 0, 0
	}
	slices.Sort(kept)
	rank := (n*99 + 99) / 100 // nearest rank: ceil(0.99 n)
	return kept[rank-1].Milliseconds(), longest.Milliseconds()
}

// esGuard keeps a client that gets the agent killed from doing it forever.
// macOS kills an ES client that misses a deadline, and the agent with it;
// launchd restarts it and the client would start again. The guard file
// counts starts that weren't followed by a clean stop: from esGuardStarts in
// a row, within esGuardWindow, the client stays off (crash_loop) until the
// window has passed or the switch file is written again.
type esGuard struct {
	file string // empty: no guard (no config directory)
	now  func() time.Time
}

const (
	esGuardFile   = "dlp-endpoint-security.running"
	esGuardStarts = 3
)

var esGuardWindow = 24 * time.Hour

func newESGuard(dir string) esGuard {
	if dir == "" {
		return esGuard{now: time.Now}
	}
	return esGuard{file: filepath.Join(dir, esGuardFile), now: time.Now}
}

// errESCrashLoop is start's refusal.
var errESCrashLoop = errors.New("the Endpoint Security client ended without a clean stop too often")

// start records a start, or refuses with errESCrashLoop. switchChanged is
// when the switch file was last written: a newer write resets the count.
func (g esGuard) start(switchChanged time.Time) error {
	if g.file == "" {
		return nil
	}
	n := 0
	if fi, err := os.Stat(g.file); err == nil {
		recent := g.now().Sub(fi.ModTime()) < esGuardWindow && fi.ModTime().After(switchChanged)
		if b, err := os.ReadFile(g.file); err == nil && recent {
			n, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	if n >= esGuardStarts {
		return errESCrashLoop
	}
	if err := os.WriteFile(g.file, []byte(strconv.Itoa(n+1)), 0o600); err != nil {
		return fmt.Errorf("the Endpoint Security guard: %w", err)
	}
	return nil
}

// clean records a clean stop.
func (g esGuard) clean() {
	if g.file != "" {
		_ = os.Remove(g.file)
	}
}
