package consent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"sentinelgo/internal/supabase"
)

// RPC names (§3, §4).
const (
	GetRequestsRPC = "agent_get_consent_requests"
	ReportRPC      = "agent_report_consent"
)

// RPC is the Supabase RPC call (supabase.Client.RPC); an interface so tests
// can fake the server.
type RPC interface {
	RPC(ctx context.Context, fn string, params, out any, opts ...supabase.CallOption) error
}

// Retrier runs fn, recovering the session once on a 401
// (auth.Service.DoWithAuthRetry).
type Retrier func(ctx context.Context, fn func() error) error

func orDirect(r Retrier) Retrier {
	if r != nil {
		return r
	}
	return func(_ context.Context, fn func() error) error { return fn() }
}

// Phases of a request (§3).
const (
	PhaseApprove = "approve" // admin-initiated, waiting for the owner
	PhaseConfirm = "confirm" // employee-initiated, approved by an admin, waiting for the owner to confirm
)

// Person is a requester, approver or owner as the server names them.
type Person struct {
	Name    string   `json:"name"`
	Email   string   `json:"email"`
	OSUsers []string `json:"os_users,omitempty"` // owner only
}

// Command is the library command a request runs.
type Command struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CommandKind string `json:"command_kind"`
}

// ScriptEntry is one OS slot of scripts, the shape agent_get_tasks uses.
// Exactly one of Body and Path is set.
type ScriptEntry struct {
	Filename string `json:"filename"`
	Body     string `json:"body,omitempty"`
	Path     string `json:"path,omitempty"`
}

// Request is one request waiting for the owner's click (§3).
type Request struct {
	RequestID   string  `json:"request_id"`
	Phase       string  `json:"phase"`
	Direction   string  `json:"direction"`
	Command     Command `json:"command"`
	RequestedBy Person  `json:"requested_by"`
	ApprovedBy  *Person `json:"approved_by"`
	Reason      string  `json:"reason"`
	RequestedAt string  `json:"requested_at"`
	ExpiresAt   string  `json:"expires_at"`
	Owner       Person  `json:"owner"`
	// Scripts holds only this agent's OS slot; empty for a native command.
	Scripts       map[string]ScriptEntry `json:"scripts"`
	ScriptSHA256  *string                `json:"script_sha256"`
	PayloadJSON   *string                `json:"payload_json"`
	PayloadSHA256 *string                `json:"payload_sha256"`
}

// Requests is agent_get_consent_requests' answer.
type Requests struct {
	ServerTime   string    `json:"server_time"`
	GraceMinutes int       `json:"grace_minutes"`
	Requests     []Request `json:"requests"`
}

// IDs lists the request ids, for Store.Reconcile.
func (r *Requests) IDs() []string {
	ids := make([]string, 0, len(r.Requests))
	for _, q := range r.Requests {
		ids = append(ids, q.RequestID)
	}
	return ids
}

// FetchRequests calls agent_get_consent_requests (§3). The agent calls it on
// each task poll, only in owner mode.
func FetchRequests(ctx context.Context, c RPC, retry Retrier) (*Requests, error) {
	var raw json.RawMessage
	if err := orDirect(retry)(ctx, func() error {
		return c.RPC(ctx, GetRequestsRPC, map[string]any{}, &raw)
	}); err != nil {
		return nil, fmt.Errorf("%s: %w", GetRequestsRPC, err)
	}
	var out Requests
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: malformed answer: %w", GetRequestsRPC, err)
	}
	return &out, nil
}

// Hashes is a request's verified hashes, recorded with the owner's click.
type Hashes struct {
	Script  string // "" for a native command
	Payload string
}

// Verify checks the request's bytes against its hashes (§2) before anything
// is shown. script is the bytes the agent will write: the inline body, or
// what it downloaded for a path; nil for a native command. On an error,
// nothing is shown and the request is only logged.
func (q *Request) Verify(script []byte) (Hashes, error) {
	if q.RequestID == "" {
		return Hashes{}, errors.New("request without an id")
	}
	if q.PayloadJSON == nil || q.PayloadSHA256 == nil {
		return Hashes{}, errors.New("request without payload_json or payload_sha256")
	}
	if got := SHA256Hex([]byte(*q.PayloadJSON)); !SameHash(got, *q.PayloadSHA256) {
		return Hashes{}, fmt.Errorf("payload_json hashes to %s, not the request's payload_sha256", got)
	}
	h := Hashes{Payload: strings.ToLower(*q.PayloadSHA256)}
	if script == nil {
		if q.ScriptSHA256 != nil {
			return Hashes{}, errors.New("request has a script_sha256 but no script")
		}
		return h, nil
	}
	if q.ScriptSHA256 == nil {
		return Hashes{}, errors.New("request has a script but no script_sha256")
	}
	if got := SHA256Hex(script); !SameHash(got, *q.ScriptSHA256) {
		return Hashes{}, fmt.Errorf("script hashes to %s, not the request's script_sha256", got)
	}
	h.Script = strings.ToLower(*q.ScriptSHA256)
	return h, nil
}

// Script returns this OS's script slot (or "all"), if the request has one.
func (q *Request) Script(goos string) (ScriptEntry, bool) {
	for _, key := range []string{goos, "all"} {
		if e, ok := q.Scripts[key]; ok && (e.Body != "" || e.Path != "") {
			return e, true
		}
	}
	return ScriptEntry{}, false
}

// OwnerMatches reports whether the console session's user is one of the
// owner's OS accounts (§3): case-insensitive, with or without a DOMAIN\
// prefix on either side. Only then is the dialog shown.
func OwnerMatches(osUsers []string, sessionUser string) bool {
	user := strings.TrimSpace(sessionUser)
	if user == "" {
		return false
	}
	for _, u := range osUsers {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if strings.EqualFold(u, user) || strings.EqualFold(bareUser(u), bareUser(user)) && (!hasDomain(u) || !hasDomain(user)) {
			return true
		}
	}
	return false
}

// hasDomain reports whether u is DOMAIN\user.
func hasDomain(u string) bool { return strings.Contains(u, `\`) }

// bareUser strips a DOMAIN\ prefix.
func bareUser(u string) string {
	if i := strings.LastIndex(u, `\`); i >= 0 {
		return u[i+1:]
	}
	return u
}

// ReportResult is agent_report_consent's answer.
type ReportResult struct {
	Status    string `json:"status"`     // "approved" or "rejected"
	NotBefore string `json:"not_before"` // with "approved": when the server queues the task
}

// Report errors (§4). The agent maps the SQLSTATE and message to these.
var (
	ErrNotForThisAgent = errors.New("consent request isn't for this agent, or the agent is revoked") // 42501
	ErrUnknownRequest  = errors.New("unknown consent request")                                       // P0002
	ErrHashMismatch    = errors.New("consent hashes don't match the request")                        // 22023 hash_mismatch
	ErrNotPending      = errors.New("consent request is no longer pending")                          // 22023 not_pending
	ErrExpired         = errors.New("consent request has expired")                                   // 22023 expired
	ErrNotOwner        = errors.New("the signed-in user isn't the device's owner")                   // 22023 not_owner
)

// Report calls agent_report_consent (§4). It's idempotent on the server, so
// a decision that failed to send is simply sent again. A refusal is one of
// the Err* values above, wrapped.
func Report(ctx context.Context, c RPC, retry Retrier, e Entry) (ReportResult, error) {
	var scriptHash any // null for a native command
	if e.ScriptSHA256 != "" {
		scriptHash = e.ScriptSHA256
	}
	params := map[string]any{
		"p_request_id":     e.RequestID,
		"p_decision":       string(e.Decision),
		"p_script_sha256":  scriptHash,
		"p_payload_sha256": e.PayloadSHA256,
		"p_os_user":        e.OSUser,
	}
	var raw json.RawMessage
	if err := orDirect(retry)(ctx, func() error {
		return c.RPC(ctx, ReportRPC, params, &raw)
	}); err != nil {
		return ReportResult{}, classifyReportError(err)
	}
	var out ReportResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return ReportResult{}, fmt.Errorf("%s: malformed answer: %w", ReportRPC, err)
	}
	return out, nil
}

// classifyReportError maps the server's SQLSTATE (§4) to an Err* value.
func classifyReportError(err error) error {
	e, ok := supabase.AsAPIError(err)
	if !ok {
		return fmt.Errorf("%s: %w", ReportRPC, err)
	}
	var known error
	switch e.Code {
	case "42501":
		known = ErrNotForThisAgent
	case "P0002":
		known = ErrUnknownRequest
	case "22023":
		switch {
		case strings.Contains(e.Message, "hash_mismatch"):
			known = ErrHashMismatch
		case strings.Contains(e.Message, "not_pending"):
			known = ErrNotPending
		case strings.Contains(e.Message, "expired"):
			known = ErrExpired
		case strings.Contains(e.Message, "not_owner"):
			known = ErrNotOwner
		}
	}
	if known == nil {
		return fmt.Errorf("%s: %w", ReportRPC, err)
	}
	return fmt.Errorf("%s: %w (%w)", ReportRPC, known, err)
}

// Final reports whether a Report error means the decision will never be
// accepted, so retrying is pointless and the local entry should go.
func Final(err error) bool {
	for _, e := range []error{ErrNotForThisAgent, ErrUnknownRequest, ErrHashMismatch, ErrNotPending, ErrExpired, ErrNotOwner} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
