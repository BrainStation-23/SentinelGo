// Package aitools reads the MCP servers (#740) and agent skills (#741)
// configured in AI coding tools, from the content of their config files. It
// does no I/O: internal/service/packages finds and reads the files.
//
// The files often hold tokens. Nothing from one is reported unless this
// package recognised it: never an environment name or value, a header, a raw
// argument, or a URL's user, path, query or fragment, and never a parse error,
// which can quote the file. Whatever isn't recognised is left out.
//
// Contract: the comment "Agent contract for MCP servers and agent skills" on
// sentinel-ops#1555.
package aitools

import (
	"cmp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kinds of item.
const (
	KindMCPServer  = "mcp_server"
	KindAgentSkill = "agent_skill"
)

// Scopes: set up for the user, or in a project.
const (
	ScopeGlobal  = "global"
	ScopeProject = "project"
)

// Clients: the AI tool a config belongs to.
const (
	ClientClaudeDesktop = "claude_desktop"
	ClientClaudeCode    = "claude_code"
	ClientCursor        = "cursor"
	ClientWindsurf      = "windsurf"
	ClientVSCode        = "vscode"
	ClientCopilot       = "copilot"
	ClientCline         = "cline"
	ClientGemini        = "gemini"
	ClientCodex         = "codex"
)

// Item is one MCP server or agent skill, as the server stores it.
type Item struct {
	Kind             string `json:"kind"`
	Name             string `json:"name"`
	Client           string `json:"client,omitempty"`
	Transport        string `json:"transport,omitempty"`
	PackageEcosystem string `json:"package_ecosystem,omitempty"`
	PackageName      string `json:"package_name,omitempty"`
	RequestedVersion string `json:"requested_version,omitempty"`
	// EndpointHost is a remote server's scheme://host[:port].
	EndpointHost string `json:"endpoint_host,omitempty"`
	Source       string `json:"source,omitempty"`
	SourceType   string `json:"source_type,omitempty"`
	Ref          string `json:"ref,omitempty"`
	Scope        string `json:"scope"`
	Location     string `json:"location"`
	User         string `json:"user,omitempty"`
}

// The server's limits (characters) on required fields and the user. The
// parsers keep every other field within its limit.
const (
	maxNameLen     = 256
	maxLocationLen = 1024
	maxUserLen     = 256
)

type identity struct{ kind, client, name, location, scope string }

func (it Item) id() identity {
	return identity{it.Kind, it.Client, it.Name, it.Location, it.Scope}
}

// plain reports whether s is 1 to n characters with no control characters
// (PostgreSQL refuses a NUL, and with it the whole upload).
func plain(s string, n int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= n && !strings.ContainsFunc(s, unicode.IsControl)
}

// Normalize drops items the server would reject and duplicates, and sorts the
// rest, so equal inventories hash the same.
func Normalize(in []Item) []Item {
	seen := make(map[identity]bool, len(in))
	out := make([]Item, 0, len(in))
	for _, it := range in {
		it.Name = strings.TrimSpace(it.Name)
		if !plain(it.Name, maxNameLen) || !plain(it.Location, maxLocationLen) || seen[it.id()] {
			continue
		}
		if !plain(it.User, maxUserLen) {
			it.User = ""
		}
		seen[it.id()] = true
		out = append(out, it)
	}
	slices.SortFunc(out, func(a, b Item) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Client, b.Client), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Location, b.Location), cmp.Compare(a.Scope, b.Scope))
	})
	return out
}
