package filedlp

// The fail-safe core of a hook that holds a file operation while it decides
// (#329): Linux fanotify permission events today. The kernel makes the
// opening process wait for our answer, so every rule here is about never
// leaving it waiting:
//
//   - every held operation gets exactly one answer;
//   - a timer answers with on_timeout (allow unless the policy says block)
//     when the decision isn't ready in time, and the late decision is dropped;
//   - when too many are already held, new ones are allowed at once (fail
//     open) and counted, so flooding the agent can't freeze the desktop;
//   - Stop answers everything still held with allow.
//
// It has no OS suffix and no syscalls: the hook supplies reply.

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"sentinelgo/internal/dlp/policy"
)

// permGate answers held operations.
type permGate struct {
	// reply answers one held operation and releases its handle; it is called
	// exactly once per submitted id.
	reply      func(id int, allow bool)
	maxPending int32

	mu      sync.Mutex
	held    map[int]func() // id → answers it with allow (Stop)
	stopped bool
	wg      sync.WaitGroup

	pending                                          atomic.Int32
	allowed, denied, timeouts, timeoutDenied, overld atomic.Uint64
}

// PermStats are a permission hook's counters, reported in the status so a
// fail-open bypass (a flood, slow scans) shows up.
type PermStats struct {
	Allowed       uint64 `json:"allowed"`
	Denied        uint64 `json:"denied"`
	Timeouts      uint64 `json:"timeouts"`       // answered by the timer
	TimeoutDenied uint64 `json:"timeout_denied"` // of which denied (on_timeout: block)
	Overloaded    uint64 `json:"overloaded"`     // allowed at once: too many held
	Pending       int32  `json:"pending"`
}

// BlockingHealth is a permission hook's state and counters
// (files.blocking in the status).
type BlockingHealth struct {
	State string `json:"state"` // running, off, stopped:watchdog, unavailable:<reason>
	// Channels are the file channels the hook holds before the write; empty
	// unless running.
	Channels []string `json:"channels"`
	Marks    int      `json:"marks"`
	PermStats
	// The macOS Endpoint Security hook's measurements (#694): how long the
	// held operations waited for an answer, and, in observe mode, how many
	// it would have blocked.
	AnswerP99Ms int64  `json:"answer_p99_ms,omitempty"`
	AnswerMaxMs int64  `json:"answer_max_ms,omitempty"`
	WouldBlock  uint64 `json:"would_block,omitempty"`
}

// blockingOff is a blocking hook's state when it could block but nothing
// asks it to: no policy enforces block, or no destination is mounted.
const blockingOff = "off"

// blockingWanted reports whether a policy may block a file on one of the
// channels: the module enforces and some policy's action is block.
func blockingWanted(c *policy.Compiled, channels map[string]bool) bool {
	if c == nil || c.Modules.Files.IsAuditOnly() {
		return false
	}
	for ch := range channels {
		if !c.ChannelEnabled(ch) {
			continue
		}
		for _, p := range c.For(ch) {
			if p.Action == policy.ActionBlock {
				return true
			}
		}
	}
	return false
}

// destChannels are the distinct channels of dests, sorted; never nil, so
// the status sends [] rather than null.
func destChannels(dests []Destination) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, d := range dests {
		if d.Channel != "" && !seen[d.Channel] {
			seen[d.Channel] = true
			out = append(out, d.Channel)
		}
	}
	sort.Strings(out)
	return out
}

func newPermGate(maxPending int, reply func(id int, allow bool)) *permGate {
	return &permGate{reply: reply, maxPending: int32(min(maxPending, 1<<20)), held: map[int]func(){}} // #nosec G115 -- capped above
}

// allowNow answers at once (not the hook's business, our own process, a
// switch turned off).
func (g *permGate) allowNow(id int) {
	g.allowed.Add(1)
	g.reply(id, true)
}

// submit holds id while decide runs in its own goroutine. decide returns
// whether to block; its ctx ends when the timer has answered. After timeout
// the timer answers allow, or deny when timeoutBlock.
func (g *permGate) submit(id int, timeout time.Duration, timeoutBlock bool, decide func(ctx context.Context) bool) {
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		g.allowNow(id)
		return
	}
	if g.pending.Load() >= g.maxPending {
		g.mu.Unlock()
		g.overld.Add(1)
		g.allowNow(id)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	var answer func(allow, byTimer bool)
	g.held[id] = func() { answer(true, false) }
	g.pending.Add(1)
	g.wg.Add(2)
	g.mu.Unlock()

	answer = func(allow, byTimer bool) {
		once.Do(func() {
			g.mu.Lock()
			delete(g.held, id)
			g.mu.Unlock()
			cancel()
			g.pending.Add(-1)
			switch {
			case byTimer && !allow:
				g.timeouts.Add(1)
				g.timeoutDenied.Add(1)
				g.denied.Add(1)
			case byTimer:
				g.timeouts.Add(1)
				g.allowed.Add(1)
			case allow:
				g.allowed.Add(1)
			default:
				g.denied.Add(1)
			}
			g.reply(id, allow)
		})
	}
	go func() {
		defer g.wg.Done()
		t := time.NewTimer(timeout)
		defer t.Stop()
		select {
		case <-t.C:
			answer(!timeoutBlock, true)
		case <-ctx.Done():
		}
	}()
	go func() {
		defer g.wg.Done()
		block := func() (b bool) {
			defer func() {
				if recover() != nil {
					b = false // a panicking decision fails open
				}
			}()
			return decide(ctx)
		}()
		if ctx.Err() != nil {
			return // already answered (timer or Stop)
		}
		answer(!block, false)
	}()
}

// permStopWait bounds how long stop waits for decisions to notice; they
// have all been answered by then, so a stuck one only leaks a goroutine.
var permStopWait = 5 * time.Second

// stop answers everything still held with allow, then waits (bounded) for
// the decisions to return. Later submissions are allowed at once.
func (g *permGate) stop() {
	g.mu.Lock()
	g.stopped = true
	allow := make([]func(), 0, len(g.held))
	for _, a := range g.held {
		allow = append(allow, a)
	}
	g.mu.Unlock()
	for _, a := range allow {
		a()
	}
	done := make(chan struct{})
	go func() { g.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(permStopWait):
	}
}

func (g *permGate) stats() PermStats {
	return PermStats{Allowed: g.allowed.Load(), Denied: g.denied.Load(), Timeouts: g.timeouts.Load(),
		TimeoutDenied: g.timeoutDenied.Load(), Overloaded: g.overld.Load(), Pending: g.pending.Load()}
}

func ptrTo[T any](v T) *T { return &v }
