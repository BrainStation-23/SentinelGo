package aitools

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// server is the part of a server's config entry that is read.
type server struct {
	command string
	args    []string
	url     string // url, serverUrl or httpUrl
	kind    string // type, or what the field holding the URL implies
}

// item turns a config entry into what is reported about it.
func (s server) item(client, name string) Item {
	it := Item{Kind: KindMCPServer, Client: client, Name: safeName(name)}
	if s.command != "" {
		it.Transport = "stdio"
		p := launchedPackage(s.command, s.args)
		it.PackageEcosystem, it.PackageName, it.RequestedVersion = p.ecosystem, p.name, p.version
		return it
	}
	if s.url == "" {
		return it
	}
	it.EndpointHost = endpointHost(s.url)
	switch strings.ToLower(s.kind) {
	case "sse":
		it.Transport = "sse"
	case "", "http", "streamable-http", "streamablehttp", "streamable_http":
		it.Transport = "http"
	}
	return it
}

// safeName keeps a URL used as a server's name from carrying a token.
func safeName(name string) string {
	if !strings.Contains(name, "://") {
		return name
	}
	if h := endpointHost(name); h != "" {
		return h
	}
	return "(url)"
}

var hostPort = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9._-]{0,252})|\[[0-9a-f:.]{2,45}\])(?::[0-9]{1,5})?$`)

// endpointHost reduces a URL to scheme://host[:port]; "" when that can't be
// done safely, as with a ${placeholder}.
func endpointHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	// An unescaped slash in a password ends the host early, so the user would
	// be taken for the host. A path like /@owner/server is fine.
	if _, rest, _ := strings.Cut(raw, "://"); u.User == nil && strings.Contains(strings.ReplaceAll(rest, "/@", ""), "@") {
		return ""
	}
	host := strings.ToLower(u.Host)
	switch u.Scheme { // Parse lower-cases it
	case "http", "https", "ws", "wss":
		if hostPort.MatchString(host) {
			return u.Scheme + "://" + host
		}
	}
	return ""
}

// decodeJSON decodes a config file, which may have comments and trailing
// commas (VS Code and Gemini CLI accept them) and a byte order mark.
func decodeJSON(data []byte, v any) bool {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	return json.Unmarshal(data, v) == nil || json.Unmarshal(stripJSONC(data), v) == nil
}

// stripJSONC blanks comments and trailing commas outside strings.
func stripJSONC(data []byte) []byte {
	out := make([]byte, 0, len(data))
	comma := -1 // index in out of a comma nothing but space has followed
	for len(data) > 0 {
		if n := commentLen(data); n > 0 {
			out, data = append(out, ' '), data[n:]
			continue
		}
		n := 1
		switch data[0] {
		case ' ', '\t', '\r', '\n':
		case ',':
			comma = len(out)
		case '}', ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case '"':
			n, comma = stringLen(data), -1
		default:
			comma = -1
		}
		out, data = append(out, data[:n]...), data[n:]
	}
	return out
}

// commentLen is the length of the comment data starts with, 0 for none.
func commentLen(data []byte) int {
	end, skip := []byte("\n"), 0
	switch {
	case bytes.HasPrefix(data, []byte("//")):
	case bytes.HasPrefix(data, []byte("/*")):
		end, skip = []byte("*/"), 2
	default:
		return 0
	}
	i := bytes.Index(data[2:], end)
	if i < 0 {
		return len(data)
	}
	return 2 + i + skip
}

// stringLen is the length of the JSON string data starts with.
func stringLen(data []byte) int {
	for i := 1; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(data)
}

// parseServers reads a map of server name to config entry. An entry that
// isn't an object is skipped.
func parseServers(client string, raw json.RawMessage) []Item {
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return nil
	}
	var items []Item
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		e := entries[name]
		var fields map[string]json.RawMessage
		if json.Unmarshal(e, &fields) != nil || fields == nil {
			continue
		}
		str := func(key string) string {
			var v string
			_ = json.Unmarshal(fields[key], &v)
			return v
		}
		s := server{command: str("command"), url: str("url"), kind: str("type")}
		if json.Unmarshal(fields["args"], &s.args) != nil {
			s.args = nil // an argument that isn't text: none is trusted
		}
		if s.url == "" {
			s.url = str("serverUrl")
		}
		switch {
		case s.url == "" && str("httpUrl") != "":
			s.url, s.kind = str("httpUrl"), "http"
		case s.kind == "" && (client == ClientGemini || client == ClientCline):
			s.kind = "sse" // what a plain url means to these two
		}
		items = append(items, s.item(client, name))
	}
	return items
}

// ParseConfig reads the MCP servers of a JSON config: {"mcpServers": {…}}, or
// {"servers": {…}} as VS Code writes it.
func ParseConfig(client string, data []byte) []Item {
	var file struct {
		MCPServers json.RawMessage `json:"mcpServers"`
		Servers    json.RawMessage `json:"servers"`
	}
	if !decodeJSON(data, &file) {
		return nil
	}
	items := parseServers(client, file.MCPServers)
	if client == ClientVSCode {
		items = append(items, parseServers(client, file.Servers)...)
	}
	return items
}

// ParseClaudeCode reads ~/.claude.json: the user's servers, and those the user
// added for one project, by project folder.
func ParseClaudeCode(data []byte) (user []Item, projects map[string][]Item) {
	var file struct {
		MCPServers json.RawMessage            `json:"mcpServers"`
		Projects   map[string]json.RawMessage `json:"projects"`
	}
	if !decodeJSON(data, &file) {
		return nil, nil
	}
	projects = map[string][]Item{}
	for path, raw := range file.Projects {
		var p struct {
			MCPServers json.RawMessage `json:"mcpServers"`
		}
		if json.Unmarshal(raw, &p) != nil {
			continue
		}
		if items := parseServers(ClientClaudeCode, p.MCPServers); len(items) > 0 {
			projects[path] = items
		}
	}
	return parseServers(ClientClaudeCode, file.MCPServers), projects
}
