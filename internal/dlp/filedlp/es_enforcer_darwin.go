package filedlp

// The Endpoint Security client in the macOS enforcer (#694): started,
// re-targeted and stopped by the volume loop, like the Linux permission hook
// by the mount loop. Everything here runs in the full build only (each call
// is behind buildflavor.DLPEnforcement), so the read-only build has no ES
// client at all.

import (
	"context"
	"errors"
	"log"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"sentinelgo/internal/dlp/policy"
)

// esRetryAfter is how long a retryable failure waits before the next try.
var esRetryAfter = time.Minute

// esUnavailable starts a files.blocking.state that names a reason.
const esUnavailable = "unavailable:"

// esRunning is a started client.
type esRunning struct {
	hook   *esHook
	client esClient
	mode   esMode
	// prefixes are the targets set (the volume loop's only); marks is their
	// number, for the status.
	prefixes []string
	marks    atomic.Int32
}

// reconcileES starts, re-targets and stops the client to match the switch,
// the policy and the mounted destinations. Called from the volume loop only.
func (e *darwinEnforcer) reconcileES(c *policy.Compiled, vols []macVolume, off bool) {
	mode := readESMode(e.opts.ConfigDir)
	e.esModeAt.Store(int32(mode))
	dests := sortedDestinations(e.policyVolumes(c, vols, off))
	e.esDests.Store(&dests)
	want := mode != esOff && blockingWanted(c, darwinChannels) && len(dests) > 0
	run := e.esRun.Load()
	if run != nil && (!want || run.mode != mode) {
		e.stopES()
		run = nil
	}
	if !want {
		e.esFail.Store(nil)
		return
	}
	prefixes := make([]string, 0, len(dests))
	for _, d := range dests {
		prefixes = append(prefixes, esTargetPrefix(d.Mount))
	}
	slices.Sort(prefixes)
	if run == nil {
		if e.esStartHeldOff(mode) {
			return
		}
		if run = e.startES(mode, c, prefixes); run == nil {
			return
		}
	}
	run.hook.setPolicyWait(c.Modules.Files.ScanTimeoutMs)
	if !slices.Equal(prefixes, run.prefixes) {
		if err := run.client.setTargets(prefixes); err != nil {
			log.Printf("DLP: Endpoint Security: can't select the monitored volumes: %v", err)
			return
		}
		run.prefixes = prefixes
		run.marks.Store(int32(len(prefixes))) // #nosec G115 -- a few mounts
	}
}

// esStartHeldOff reports whether the last failure in this mode rules out
// another try, for now or for good.
func (e *darwinEnforcer) esStartHeldOff(mode esMode) bool {
	f := e.esFail.Load()
	return f != nil && e.esFailIn == mode && (!esRetryable(*f) || time.Since(e.esFailAt) < esRetryAfter)
}

// sortedDestinations lists the destinations, longest mount point first, so a
// file maps to its innermost mount.
func sortedDestinations(m map[string]Destination) []Destination {
	out := make([]Destination, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Destination) int {
		if len(a.Mount) != len(b.Mount) {
			return len(b.Mount) - len(a.Mount)
		}
		return strings.Compare(a.Mount, b.Mount)
	})
	return out
}

// startES starts a client in mode, selecting prefixes before anything is
// delivered. A failure is recorded for the status and the retry rules.
func (e *darwinEnforcer) startES(mode esMode, c *policy.Compiled, prefixes []string) *esRunning {
	var changed time.Time
	if e.opts.ConfigDir != "" {
		if fi, err := os.Stat(filepath.Join(e.opts.ConfigDir, ESSwitchFile)); err == nil {
			changed = fi.ModTime()
		}
	}
	if err := e.esGuard.start(changed); err != nil {
		reason := esReasonError
		if errors.Is(err, errESCrashLoop) {
			reason = esReasonCrashLoop
		}
		e.failES(mode, reason, err)
		return nil
	}
	hook := newESHook(mode, e.esRelevant, e.esJudge)
	hook.setPolicyWait(c.Modules.Files.ScanTimeoutMs)
	self := e.opts.Exe
	if self == "" {
		self, _ = os.Executable()
	}
	client, reason := e.esStart(self, hook.handle)
	if client == nil {
		e.esGuard.clean()
		e.failES(mode, reason, nil)
		return nil
	}
	hook.client = client
	run := &esRunning{hook: hook, client: client, mode: mode}
	err := client.setTargets(prefixes)
	if err == nil {
		err = client.subscribe()
	}
	if err != nil {
		hook.stop()
		client.close()
		e.esGuard.clean()
		e.failES(mode, esReasonError, err)
		return nil
	}
	run.prefixes = prefixes
	run.marks.Store(int32(len(prefixes))) // #nosec G115 -- a few mounts
	e.esFail.Store(nil)
	e.esRun.Store(run)
	log.Printf("DLP: Endpoint Security client started (%s; removable drives and network shares)", mode)
	return run
}

func (e *darwinEnforcer) failES(mode esMode, reason string, err error) {
	if prev := e.esFail.Load(); prev == nil || *prev != reason {
		if err != nil {
			log.Printf("DLP: file blocking unavailable (%s): %v", reason, err)
		} else {
			log.Printf("DLP: file blocking unavailable (%s)", reason)
		}
	}
	e.esFail.Store(&reason)
	e.esFailAt, e.esFailIn = time.Now(), mode
}

// stopES answers everything held, then deletes the client; its counters are
// kept for the status.
func (e *darwinEnforcer) stopES() {
	run := e.esRun.Swap(nil)
	if run == nil {
		return
	}
	run.hook.stop()
	run.client.close()
	last := &BlockingHealth{}
	run.hook.health(last)
	last.Pending = 0
	e.esLast.Store(last)
	e.esGuard.clean()
	log.Printf("DLP: Endpoint Security client stopped")
}

// esDestinationOf maps a path to the destination the client covers.
func (e *darwinEnforcer) esDestinationOf(p string) (Destination, bool) {
	for _, d := range *e.esDests.Load() {
		if p == d.Mount || strings.HasPrefix(p, esTargetPrefix(d.Mount)) {
			return d, true
		}
	}
	return Destination{}, false
}

// esRelevant is decided on ES's thread, without waiting: a copy (copyfile)
// onto a destination, or a new file a copy program creates there. Everything
// else is allowed at once and left to the after-write path.
func (e *darwinEnforcer) esRelevant(ev esEvent) bool {
	if ev.Target == "" || e.localOff.Load() {
		return false
	}
	if _, ok := e.esDestinationOf(ev.Target); !ok {
		return false
	}
	switch ev.Kind {
	case esCopyfile, esClone:
		return ev.Source != ""
	case esCreate:
		return !ev.Existing && isMacCopyProgram(ev)
	default:
		return false
	}
}

// esJudge decides one held event by its sources: the copy's source, or the
// files the copy program has open for reading. observe decides without
// effects (no event, block or dialog).
func (e *darwinEnforcer) esJudge(ctx context.Context, ev esEvent, observe bool) bool {
	dest, ok := e.esDestinationOf(ev.Target)
	if !ok {
		return false
	}
	isDest := func(p string) bool { _, ok := e.esDestinationOf(p); return ok }
	method := MethodOpenFile
	var sources []SourceRef
	switch ev.Kind {
	case esCopyfile, esClone:
		method = MethodOSCopy
		if !isDest(ev.Source) {
			sources = []SourceRef{{Path: ev.Source, Dev: ev.SourceDev, Ino: ev.SourceIno, At: time.Now()}}
		}
	case esCreate:
		sources = esOpenSources(ev.PID, isDest, maxOpenSources)
	}
	if len(sources) == 0 || ctx.Err() != nil {
		return false
	}
	uid := strconv.FormatUint(uint64(ev.UID), 10)
	r := Request{Path: ev.Target, Dest: dest, At: time.Now(), Sources: sources,
		Proc: Process{PID: ev.PID, Name: path.Base(ev.Exe), Exe: ev.Exe, UID: uid, User: macUserName(uid)}}
	if observe {
		return e.decider.WouldBlockBySources(ctx, r, method)
	}
	return e.decider.DecideBySources(ctx, r, method).Block
}

// esOpenSources is a test seam: a process's open files.
var esOpenSources = darwinOpenSources

// macUserName is uid's account name, or the uid.
func macUserName(uid string) string {
	if uid == "0" {
		return "root"
	}
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return uid
}

// esBlockingHealth is files.blocking: the client's state and counters.
// Running in observe mode it never blocks, so it is reported unavailable
// (observe_only) with its measurements.
func (e *darwinEnforcer) esBlockingHealth() *BlockingHealth {
	if run := e.esRun.Load(); run != nil {
		b := &BlockingHealth{State: stateRunning, Channels: destChannels(*e.esDests.Load()), Marks: int(run.marks.Load())}
		if run.mode != esEnforce {
			b.State, b.Channels = esUnavailable+esReasonObserveOnly, []string{}
		}
		run.hook.health(b)
		return b
	}
	b := &BlockingHealth{State: blockingOff, Channels: []string{}}
	switch f := e.esFail.Load(); {
	case f != nil:
		b.State = esUnavailable + *f
	case esMode(e.esModeAt.Load()) == esOff:
		b.State = esUnavailable + esReasonNotEnabled
	}
	if last := e.esLast.Load(); last != nil {
		b.PermStats, b.AnswerP99Ms, b.AnswerMaxMs, b.WouldBlock = last.PermStats, last.AnswerP99Ms, last.AnswerMaxMs, last.WouldBlock
	}
	return b
}
