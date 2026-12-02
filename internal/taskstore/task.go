package taskstore

import (
	"encoding/json"
	"time"

	"sentinelgo/internal/artifact"
)

// Command kinds sent as Task.CommandKind.
const (
	// CommandKindNative is run by a Go handler in the agent, matched by slug.
	CommandKindNative = "native"
	// CommandKindSystem is a seeded script sent by console buttons, toggles
	// and policies. It usually changes the machine.
	CommandKindSystem = "system"
	// CommandKindNormal is a user-authored script.
	CommandKindNormal = "normal"
)

// Task represents a task from agent_get_tasks RPC response
type Task struct {
	ID          string                 `json:"task_id"`
	CommandID   string                 `json:"command_id"`
	Slug        string                 `json:"slug"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Category    string                 `json:"category"`
	Tags        []string               `json:"tags"`
	Payload     map[string]interface{} `json:"payload"`
	Scripts     map[string]interface{} `json:"scripts"`
	// CommandKind is the backend command's kind: CommandKindNative,
	// CommandKindSystem or CommandKindNormal (sentinel-ops#403). "" means
	// unknown: an older backend that doesn't send it, or a JSON null for a
	// command that was deleted.
	CommandKind string `json:"command_kind"`
	// Artifacts are files the agent downloads and verifies before running
	// the script (contract v1 §1, #134). Empty for most tasks.
	Artifacts   []artifact.Spec `json:"artifacts"`
	Status      string          `json:"status"`
	Note        string          `json:"note"`
	AssignedAt  *time.Time      `json:"assigned_at"`
	CompletedAt *time.Time      `json:"completed_at"`
	CreatedAt   *time.Time      `json:"created_at"`
	UpdatedAt   *time.Time      `json:"updated_at"`
	CreatedBy   string          `json:"created_by"`
	// The consent fields of contract v1 §5 (#581, Compliance-OS#1277). A v1
	// server always sends them, null where they don't apply.
	//
	// RequestID is the command request that started the task, "" if none.
	RequestID string `json:"request_id"`
	// Provenance is who started it: request, policy, remediation or
	// housekeeping. "" (missing or null) is refused, like any other value.
	Provenance string `json:"provenance"`
	// NotBefore is when the server let the task go out; informational, the
	// agent counts the grace period from its own record of the click.
	NotBefore *time.Time `json:"not_before"`
	// ScriptSHA256 is the hex SHA-256 of the script bytes for this OS, ""
	// for a native command.
	ScriptSHA256 string `json:"script_sha256"`
	// PayloadJSON is the payload frozen as an exact string; when set, the
	// agent writes it verbatim as payload.json. nil means null.
	PayloadJSON *string `json:"payload_json"`
	// PayloadSHA256 is the hex SHA-256 of PayloadJSON's bytes.
	PayloadSHA256 string `json:"payload_sha256"`
	// Result is the structured outcome the agent reports with the final
	// status (exit_code plus anything the script wrote, sentinel-ops#49).
	// Agent-side only: kept in the local store so a retried report carries
	// it, never read from the server.
	Result map[string]interface{} `json:"-"`
}

// AgentTasksResponse represents the response from agent_get_tasks RPC
type AgentTasksResponse struct {
	ServerTime string `json:"server_time"`
	Tasks      []Task `json:"tasks"`
	// Config is the server's agent settings (sentinel-ops#902, #466),
	// absent from older servers. GetTasks hands it to remoteconfig.
	Config json.RawMessage `json:"config,omitempty"`
}
