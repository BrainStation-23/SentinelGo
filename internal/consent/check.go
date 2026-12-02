package consent

import (
	"strings"
	"time"
)

// Verdict is what the executor does with a request's task (§5).
type Verdict int

// Verdicts.
const (
	// Run: a matching allow entry whose grace period has passed.
	Run Verdict = iota
	// Hold: a matching allow entry, still inside the grace period. The task
	// stays queued and is checked again later.
	Hold
	// Missing: no allow entry for the request (none, or a deny).
	Missing
	// Mismatch: the entry's hashes differ from the task's, or the task lacks
	// a hash it must carry.
	Mismatch
)

func (v Verdict) String() string {
	switch v {
	case Run:
		return "run"
	case Hold:
		return "hold"
	case Missing:
		return ErrorCodeMissing
	case Mismatch:
		return ErrorCodeMismatch
	}
	return "unknown"
}

// TaskFacts is what Check needs from a task with provenance "request".
type TaskFacts struct {
	RequestID     string
	ScriptSHA256  string
	PayloadSHA256 string
	// HasScript is false for a native command, whose script_sha256 is null.
	HasScript bool
}

// Check decides whether a request's task may run now. e is the local entry
// for t.RequestID, or nil. When the verdict is Hold, runAt is when the grace
// period ends.
//
// The task's hashes must equal the entry's, and the executor checks that the
// bytes it received hash to the task's values, so the script and payload
// that run are the ones the owner allowed.
func Check(e *Entry, t TaskFacts, now time.Time) (v Verdict, runAt time.Time) {
	if t.RequestID == "" || e == nil || e.RequestID != t.RequestID || e.Decision != DecisionAllow {
		return Missing, time.Time{}
	}
	if t.PayloadSHA256 == "" || (t.HasScript && t.ScriptSHA256 == "") {
		return Mismatch, time.Time{}
	}
	if !strings.EqualFold(e.PayloadSHA256, t.PayloadSHA256) || !strings.EqualFold(e.ScriptSHA256, t.ScriptSHA256) {
		return Mismatch, time.Time{}
	}
	runAt = e.DecidedAt.Add(Grace(e.GraceMinutes))
	if now.Before(runAt) {
		return Hold, runAt
	}
	return Run, runAt
}
