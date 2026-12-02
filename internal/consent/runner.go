package consent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime"
	"sync"
	"time"

	"sentinelgo/internal/consent/dialog"
	"sentinelgo/internal/sanitize"
)

// ReaskAfter is how long a dismissed or unanswered request waits before the
// owner is asked again in the same session (#581 item 3: every 2 h while the
// owner is active). A new console session (the next sign-in) asks at once.
const ReaskAfter = 2 * time.Hour

// askWait bounds one dialog; the helper closes it a little earlier.
const askWait = 16 * time.Minute

// Prompt is what the owner is shown.
type Prompt struct {
	ID        string
	Title     string
	Message   string
	Script    string
	Variables string
	Details   *dialog.Details
}

// Asker is the session helpers as the runner sees them.
type Asker interface {
	// ConsoleUser returns the session at the console and its user, as the OS
	// reports the helper's identity there; ok is false when nobody is at the
	// console or no helper runs there.
	ConsoleUser() (sessionID, user string, ok bool)
	// Ask shows p in that session and returns "allow", "deny" or "dismiss".
	Ask(ctx context.Context, sessionID string, p Prompt) (string, error)
}

// Runner fetches the requests waiting for the owner on each task poll, asks
// the owner at the console, records the click in the Store and reports it
// (§3, §4). It runs in the service; only the service writes the store.
type Runner struct {
	RPC   RPC
	Retry Retrier
	Store *Store
	Asker Asker
	// Download reads a path script from the command-scripts bucket.
	Download func(ctx context.Context, path string) ([]byte, error)
	// Enabled reports whether local consent is in force; default:
	// Enforced(LoadMode(ModePath)) is wired by the caller.
	Enabled func() bool
	GOOS    string           // default runtime.GOOS
	Now     func() time.Time // default time.Now

	mu       sync.Mutex
	asked    map[string]asked // request ID → when and where it was last shown
	inflight map[string]bool
	wg       sync.WaitGroup
}

type asked struct {
	at      time.Time
	session string
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) goos() string {
	if r.GOOS != "" {
		return r.GOOS
	}
	return runtime.GOOS
}

// Wait waits for the dialogs Poll started; for tests and shutdown.
func (r *Runner) Wait() { r.wg.Wait() }

// Poll is one pass: fetch, reconcile, resend unreported decisions, and ask
// the owner about each request not decided yet. Dialogs run in the
// background, so Poll returns quickly.
func (r *Runner) Poll(ctx context.Context) error {
	if r.Enabled != nil && !r.Enabled() {
		return nil
	}
	reqs, err := FetchRequests(ctx, r.RPC, r.Retry)
	if err != nil {
		return err
	}
	if err := r.Store.Reconcile(reqs.IDs(), r.now()); err != nil {
		log.Printf("Consent: %v", err)
	}
	r.resend(ctx)

	sessionID, user, atConsole := r.Asker.ConsoleUser()
	for i := range reqs.Requests {
		q := reqs.Requests[i]
		if !atConsole || !OwnerMatches(q.Owner.OSUsers, user) {
			continue // waits for the owner to sign in at the console
		}
		if !r.due(q.RequestID, sessionID) {
			continue
		}
		p, hashes, err := r.prompt(ctx, &q, reqs.GraceMinutes)
		if err != nil {
			// Nothing is shown for a request whose bytes don't match.
			log.Printf("Consent: request %s not shown: %v", sanitize.ForLog(q.RequestID), err)
			continue
		}
		r.start(q.RequestID, sessionID)
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.ask(ctx, q.RequestID, sessionID, user, p, hashes, reqs.GraceMinutes)
		}()
	}
	return nil
}

// due reports whether the request should be shown now: it has no local
// decision, no dialog is open, and it wasn't shown in this session within
// ReaskAfter.
func (r *Runner) due(requestID, sessionID string) bool {
	if _, decided, err := r.Store.Get(requestID); err != nil || decided {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight[requestID] {
		return false
	}
	a, ok := r.asked[requestID]
	return !ok || a.session != sessionID || r.now().Sub(a.at) >= ReaskAfter
}

func (r *Runner) start(requestID, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.asked == nil {
		r.asked = map[string]asked{}
		r.inflight = map[string]bool{}
	}
	r.asked[requestID] = asked{at: r.now(), session: sessionID}
	r.inflight[requestID] = true
}

func (r *Runner) finish(requestID string) {
	r.mu.Lock()
	delete(r.inflight, requestID)
	r.mu.Unlock()
}

// ask shows one request and records the owner's choice.
func (r *Runner) ask(ctx context.Context, requestID, sessionID, user string, p Prompt, h Hashes, grace int) {
	defer r.finish(requestID)
	actx, cancel := context.WithTimeout(ctx, askWait)
	choice, err := r.Asker.Ask(actx, sessionID, p)
	cancel()
	if err != nil {
		log.Printf("Consent: request %s: no answer: %v", sanitize.ForLog(requestID), err)
		return
	}
	var d Decision
	switch choice {
	case string(DecisionAllow):
		d = DecisionAllow
	case string(DecisionDeny):
		d = DecisionDeny
	default:
		return // dismissed: asked again after ReaskAfter or at the next sign-in
	}
	e := Entry{RequestID: requestID, ScriptSHA256: h.Script, PayloadSHA256: h.Payload, Decision: d,
		DecidedAt: r.now(), OSUser: user, GraceMinutes: grace}
	if err := r.Store.Put(e); err != nil {
		log.Printf("Consent: request %s: can't record the decision: %v", sanitize.ForLog(requestID), err)
		return
	}
	log.Printf("Consent: the owner chose %s for request %s", d, sanitize.ForLog(requestID))
	r.report(ctx, e)
}

// resend reports the decisions the server hasn't accepted yet.
func (r *Runner) resend(ctx context.Context) {
	entries, err := r.Store.Entries()
	if err != nil {
		log.Printf("Consent: %v", err)
		return
	}
	for _, e := range entries {
		if !e.Reported {
			r.report(ctx, e)
		}
	}
}

// report sends a decision (§4). Accepted: the entry is marked reported. A
// final refusal (hash_mismatch, expired, …) discards it, so nothing runs on
// it; anything else is retried on the next poll.
func (r *Runner) report(ctx context.Context, e Entry) {
	res, err := Report(ctx, r.RPC, r.Retry, e)
	switch {
	case err == nil:
		e.Reported = true
		if perr := r.Store.Put(e); perr != nil {
			log.Printf("Consent: request %s: %v", sanitize.ForLog(e.RequestID), perr)
		}
		log.Printf("Consent: request %s reported (%s)", sanitize.ForLog(e.RequestID), sanitize.ForLog(res.Status))
	case Final(err):
		log.Printf("Consent: request %s refused by the server, discarding the decision: %v", sanitize.ForLog(e.RequestID), err)
		if derr := r.Store.Delete(e.RequestID); derr != nil {
			log.Printf("Consent: %v", derr)
		}
	default:
		log.Printf("Consent: request %s: report failed, retrying on the next poll: %v", sanitize.ForLog(e.RequestID), err)
	}
}

// prompt checks the request's bytes against its hashes and builds the
// dialog. A path script is downloaded first, so the owner sees exactly the
// bytes that were hashed.
func (r *Runner) prompt(ctx context.Context, q *Request, grace int) (Prompt, Hashes, error) {
	var script []byte
	var scriptName string
	if s, ok := q.Script(r.goos()); ok {
		scriptName = s.Filename
		if s.Path != "" {
			if r.Download == nil {
				return Prompt{}, Hashes{}, errors.New("path script and no downloader")
			}
			b, err := r.Download(ctx, s.Path)
			if err != nil {
				return Prompt{}, Hashes{}, fmt.Errorf("download script: %w", err)
			}
			script = b
		} else {
			script = []byte(s.Body)
		}
	}
	h, err := q.Verify(script)
	if err != nil {
		return Prompt{}, Hashes{}, err
	}
	return Prompt{
		ID:        q.RequestID,
		Title:     promptTitle(q),
		Message:   promptMessage(q, grace),
		Script:    string(script),
		Variables: prettyJSON(*q.PayloadJSON),
		Details:   promptDetails(q, grace, scriptName, h),
	}, h, nil
}

// promptDetails is the request's parts for a dialog that lays them out
// (Windows, #595). Times are display text in this device's time zone.
func promptDetails(q *Request, grace int, scriptName string, h Hashes) *dialog.Details {
	d := &dialog.Details{
		Command:          commandName(q),
		Description:      q.Command.Description,
		Phase:            q.Phase,
		RequestedBy:      q.RequestedBy.Name,
		RequestedByEmail: q.RequestedBy.Email,
		Reason:           q.Reason,
		RequestedAt:      displayTime(q.RequestedAt),
		ExpiresAt:        displayTime(q.ExpiresAt),
		GraceMinutes:     int(Grace(grace) / time.Minute),
		ScriptSHA256:     h.Script,
	}
	if h.Script != "" {
		d.ScriptName = scriptName
	}
	if q.ApprovedBy != nil {
		d.ApprovedBy = person(*q.ApprovedBy)
	}
	return d
}

// displayTime is an RFC 3339 time as "2 Jan 2006, 15:04" local time, or ""
// when it doesn't parse.
func displayTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.Local().Format("2 Jan 2006, 15:04")
}

func commandName(q *Request) string {
	if q.Command.Name != "" {
		return q.Command.Name
	}
	return q.Command.Slug
}

func promptTitle(q *Request) string {
	if q.Phase == PhaseConfirm {
		return fmt.Sprintf("Run %q now?", commandName(q))
	}
	return fmt.Sprintf("IT request: %q", commandName(q))
}

// promptMessage is the dialog text (#581 item 3).
func promptMessage(q *Request, grace int) string {
	var b bytes.Buffer
	if q.Phase == PhaseConfirm {
		approver := "IT"
		if q.ApprovedBy != nil && q.ApprovedBy.Name != "" {
			approver = person(*q.ApprovedBy)
		}
		fmt.Fprintf(&b, "You requested %q, approved by %s. Run it now?\n", commandName(q), approver)
	} else {
		fmt.Fprintf(&b, "%s asks to run %q on this device.\n", person(q.RequestedBy), commandName(q))
	}
	if t, err := time.Parse(time.RFC3339, q.RequestedAt); err == nil {
		fmt.Fprintf(&b, "Requested: %s\n", t.Local().Format("2 Jan 2006 15:04"))
	}
	if q.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", q.Reason)
	}
	if q.Command.Description != "" {
		fmt.Fprintf(&b, "\n%s\n", q.Command.Description)
	}
	fmt.Fprintf(&b, "\nIf you allow it, it runs about %d minutes later, with full rights on this device. Use View script to see exactly what runs.",
		int(Grace(grace)/time.Minute))
	return b.String()
}

func person(p Person) string {
	switch {
	case p.Name != "" && p.Email != "":
		return fmt.Sprintf("%s (%s)", p.Name, p.Email)
	case p.Name != "":
		return p.Name
	case p.Email != "":
		return p.Email
	}
	return "IT"
}

// prettyJSON indents the payload for reading; invalid JSON is shown as is.
func prettyJSON(s string) string {
	var b bytes.Buffer
	if json.Indent(&b, []byte(s), "", "  ") != nil {
		return s
	}
	return b.String()
}
