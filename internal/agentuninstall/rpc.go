package agentuninstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"sentinelgo/internal/supabase"
)

// RPC names of the contract (§2, §4).
const (
	GrantRPC  = "agent_get_uninstall_grant"
	ReportRPC = "agent_report_uninstall"
)

// RPC is the Supabase RPC call (supabase.Client.RPC); an interface so tests
// can fake the server.
type RPC interface {
	RPC(ctx context.Context, fn string, params, out any, opts ...supabase.CallOption) error
}

// Retrier runs fn, recovering the session once on a 401
// (auth.Service.DoWithAuthRetry).
type Retrier func(ctx context.Context, fn func() error) error

// GrantRefusedError is the server refusing the grant (§2). Message is the
// server's reason; it never holds the token.
type GrantRefusedError struct {
	Code    string
	Message string
}

func (e *GrantRefusedError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = "no reason given"
	}
	if e.Code != "" {
		return fmt.Sprintf("uninstall grant refused: %s (%s)", msg, e.Code)
	}
	return "uninstall grant refused: " + msg
}

// Grant fetches the uninstall token for taskID. It returns "" when
// protection is off (token: null). A 4xx answer other than a 401 is a
// *GrantRefusedError. The token must stay in memory: callers never log it.
func Grant(ctx context.Context, c RPC, retry Retrier, taskID string) (string, error) {
	if taskID == "" {
		return "", errors.New("uninstall grant: the task has no id")
	}
	if retry == nil {
		retry = func(_ context.Context, fn func() error) error { return fn() }
	}
	var raw json.RawMessage
	err := retry(ctx, func() error {
		return c.RPC(ctx, GrantRPC, map[string]any{"p_task_id": taskID}, &raw)
	})
	if err != nil {
		if e, ok := supabase.AsAPIError(err); ok && e.Status >= 400 && e.Status < 500 && !supabase.IsUnauthorized(err) {
			return "", &GrantRefusedError{Code: e.Code, Message: e.Message}
		}
		return "", fmt.Errorf("%s: %w", GrantRPC, err)
	}
	var out struct {
		Token *string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("%s: malformed answer", GrantRPC)
	}
	if out.Token == nil {
		return "", nil
	}
	return *out.Token, nil
}

// Report is agent_report_uninstall's payload (§4).
type Report struct {
	Reason       string `json:"reason"`
	TaskID       string `json:"task_id,omitempty"`
	Method       Method `json:"method,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
}

// ReasonConsole is the reason for an uninstall the console asked for.
const ReasonConsole = "console"

// SendReport calls agent_report_uninstall. The answer is ignored.
func SendReport(ctx context.Context, c RPC, retry Retrier, r Report) error {
	if retry == nil {
		retry = func(_ context.Context, fn func() error) error { return fn() }
	}
	var raw json.RawMessage
	return retry(ctx, func() error {
		return c.RPC(ctx, ReportRPC, map[string]any{"p_payload": r}, &raw)
	})
}
