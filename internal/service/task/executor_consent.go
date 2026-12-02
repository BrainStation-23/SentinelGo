package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/consent"
	"sentinelgo/internal/sanitize"
	"sentinelgo/internal/taskstore"
)

// consentGate holds what the executor needs for contract v1 §5 (#581).
type consentGate struct {
	store *consent.Store
	// enforced reports whether local consent is required for request tasks:
	// owner mode on an OS that can show the dialog. A func so the pinned mode
	// is read each time and tests can switch it.
	enforced func() bool
	now      func() time.Time
	held     *sync.Map // task ID → logged run-at (time.Time), so a hold is logged once
}

func newConsentGate(cfg *config.Config) consentGate {
	g := consentGate{now: time.Now, held: &sync.Map{}, enforced: func() bool { return false }}
	if cfg == nil || cfg.Path == "" {
		return g
	}
	g.store = consent.NewStore(consent.StorePath(cfg.Path))
	modePath := consent.ModePath(cfg.Path)
	g.enforced = func() bool { return consent.Enforced(consent.LoadMode(modePath)) }
	return g
}

// consentError is a refusal with the error_code the server expects in
// result.error_code (§5).
type consentError struct {
	code string
	msg  string
}

func (e *consentError) Error() string { return e.msg }

// resultFor returns the structured result for err: {"error_code": ...} for a
// consent refusal, nil otherwise.
func resultFor(err error) map[string]interface{} {
	var ce *consentError
	if errors.As(err, &ce) && ce.code != "" {
		return map[string]interface{}{"error_code": ce.code}
	}
	return nil
}

// gateVerdict is what gateTask decided.
type gateVerdict int

const (
	gateRun    gateVerdict = iota // go ahead
	gateHold                      // leave the task queued, check again later
	gateRefuse                    // fail the task with err
)

// gateTask checks a task before it's marked executing: a valid provenance,
// the frozen payload, and for a request in owner mode a matching local
// "allow" whose grace period has passed. It runs on the read-only build too,
// whose native tasks carry provenance like any other.
//
// When the frozen payload_json is present it replaces the payload map, so
// what runs is exactly what was approved.
func (s *TaskExecutorService) gateTask(task *taskstore.Task) (gateVerdict, error) {
	if !consent.ValidProvenance(task.Provenance) {
		return gateRefuse, fmt.Errorf("refused: the task has no valid provenance (%q); this agent needs a console on agent contract v1",
			sanitize.ForLog(task.Provenance))
	}
	needConsent := task.Provenance == consent.ProvenanceRequest && s.consent.enforced()
	if err := applyFrozenPayload(task, needConsent); err != nil {
		return gateRefuse, err
	}
	if !needConsent {
		return gateRun, nil
	}

	var entry *consent.Entry
	if s.consent.store != nil {
		e, found, err := s.consent.store.Get(task.RequestID)
		if err != nil {
			// A damaged store is no consent, never consent.
			log.Printf("Executor: consent store: %v", err)
		} else if found {
			entry = &e
		}
	}
	facts := consent.TaskFacts{
		RequestID:     task.RequestID,
		ScriptSHA256:  task.ScriptSHA256,
		PayloadSHA256: task.PayloadSHA256,
		HasScript:     !s.isNative(task.Slug) && task.CommandKind != taskstore.CommandKindNative,
	}
	verdict, runAt := consent.Check(entry, facts, s.consent.now())
	switch verdict {
	case consent.Run:
		s.consent.held.Delete(task.ID)
		return gateRun, nil
	case consent.Hold:
		if prev, ok := s.consent.held.Swap(task.ID, runAt); !ok || !prev.(time.Time).Equal(runAt) {
			log.Printf("Executor: task %s waits for its consent grace period, until %s", task.ID, runAt.Format(time.RFC3339))
		}
		return gateHold, nil
	case consent.Mismatch:
		s.useConsent(task.RequestID)
		return gateRefuse, &consentError{code: consent.ErrorCodeMismatch,
			msg: "refused: the task's script or payload differs from what the device's owner allowed"}
	default:
		return gateRefuse, &consentError{code: consent.ErrorCodeMissing,
			msg: "refused: the device's owner hasn't allowed this request on the device"}
	}
}

// useConsent deletes the request's local entry: a consent is used once.
func (s *TaskExecutorService) useConsent(requestID string) {
	if s.consent.store == nil || requestID == "" {
		return
	}
	if err := s.consent.store.Delete(requestID); err != nil {
		log.Printf("Executor: consent store: %v", err)
	}
}

// applyFrozenPayload checks payload_json against payload_sha256 and makes it
// the task's payload. required is set for a request that needs local
// consent: it must carry both.
func applyFrozenPayload(task *taskstore.Task, required bool) error {
	if task.PayloadJSON == nil {
		if required {
			return &consentError{code: consent.ErrorCodeMismatch, msg: "refused: the request's task has no payload_json"}
		}
		return nil
	}
	got := consent.SHA256Hex([]byte(*task.PayloadJSON))
	switch {
	case task.PayloadSHA256 != "" && !consent.SameHash(got, task.PayloadSHA256):
		return mismatch(task, "refused: payload_json doesn't match payload_sha256")
	case task.PayloadSHA256 == "" && required:
		return mismatch(task, "refused: the request's task has no payload_sha256")
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(*task.PayloadJSON), &payload); err != nil {
		return mismatch(task, "refused: payload_json isn't a JSON object")
	}
	task.Payload = payload
	return nil
}

// verifyScript checks the script bytes the agent received against the task's
// script_sha256 before anything is written to disk. A request in owner mode
// must carry the hash (gateTask already required it); other tasks are
// checked when they carry one.
func verifyScript(task taskstore.Task, script []byte) error {
	if task.ScriptSHA256 == "" {
		return nil
	}
	if !consent.SameHash(consent.SHA256Hex(script), task.ScriptSHA256) {
		return mismatch(&task, "refused: the script received doesn't match script_sha256")
	}
	return nil
}

// mismatch is a hash refusal; consent_mismatch for a request, plain otherwise.
func mismatch(task *taskstore.Task, msg string) error {
	if task.Provenance == consent.ProvenanceRequest {
		return &consentError{code: consent.ErrorCodeMismatch, msg: msg}
	}
	return errors.New(msg)
}

// refuseTask reports a task the gate refused. It never ran, and nothing of
// it was written to disk.
func (s *TaskExecutorService) refuseTask(ctx context.Context, task taskstore.Task, err error) {
	log.Printf("Executor: Task %s refused: %v", task.ID, sanitize.ForLog(err.Error()))
	if rerr := s.pollingSvc.ReportTaskResult(ctx, task.ID, "failed", capNote(err.Error()), resultFor(err)); rerr != nil {
		log.Printf("Executor: Failed to report task status: %v", rerr)
	}
}
