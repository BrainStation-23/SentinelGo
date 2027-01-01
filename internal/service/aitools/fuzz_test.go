package aitools

import (
	"strings"
	"testing"
)

// The files are in user-writable folders: any input must return without
// panicking, and what comes back must keep to the contract.
func checkItems(t *testing.T, items []Item) {
	t.Helper()
	for _, it := range items {
		if len(it.PackageName) > maxPackageLen || len(it.RequestedVersion) > 128 || len(it.EndpointHost) > 300 ||
			len(it.Source) > 256 || len(it.SourceType) > 40 || len(it.Ref) > 128 {
			t.Fatalf("a field is over the server's limit: %+v", it)
		}
		if it.EndpointHost != "" {
			_, host, ok := strings.Cut(it.EndpointHost, "://")
			if !ok || strings.ContainsAny(host, "/?#@ ${}") {
				t.Fatalf("endpoint is more than a host: %q", it.EndpointHost)
			}
		}
	}
}

func FuzzParseMCPConfig(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"a":{"command":"npx","args":["-y","b@1"]}}}`))
	f.Add([]byte(`{"servers":{"a":{"url":"https://u:p@x.example/p?q#f"},},} // c`))
	f.Add([]byte(`{"projects":{"/x":{"mcpServers":{"a":{"command":"docker run x"}}}}}`))
	f.Add([]byte(`/*`))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkItems(t, ParseConfig(ClientVSCode, data))
		user, projects := ParseClaudeCode(data)
		checkItems(t, user)
		for _, items := range projects {
			checkItems(t, items)
		}
	})
}

func FuzzParseCodexConfig(f *testing.F) {
	f.Add([]byte("[mcp_servers.a]\ncommand = \"npx\"\nargs = [\"-y\",\n 'b@1' ]\n"))
	f.Add([]byte("[mcp_servers.\"a\"]\nurl = \"https://x.example\"\nn = '''\n"))
	f.Add([]byte("args = ["))
	f.Fuzz(func(t *testing.T, data []byte) { checkItems(t, ParseCodex(data)) })
}

func FuzzParseSkillLock(f *testing.F) {
	f.Add([]byte(`{"version":3,"skills":{"a":{"source":"o/r","sourceType":"github","ref":"main"}}}`))
	f.Add([]byte(`{"skills":{"a":null}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		items, _ := ParseSkillLock(data)
		checkItems(t, items)
	})
}
