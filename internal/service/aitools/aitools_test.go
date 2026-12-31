package aitools

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// secret stands for a token anywhere in a config. Nothing reported may hold it.
const secret = "SECRETt0k3n"

func assertNoLeak(t *testing.T, items []Item) {
	t.Helper()
	b, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), strings.ToLower(secret)) {
		t.Errorf("a secret is reported: %s", b)
	}
}

func TestLaunchedPackage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		line string // the command and its arguments, by "|"
		want pkgRef
	}{
		{"npx|-y|@modelcontextprotocol/server-github@2025.4.8|--token|" + secret, pkgRef{"npm", "@modelcontextprotocol/server-github", "2025.4.8"}},
		{"npx|mcp-remote|https://x.example/" + secret, pkgRef{"npm", "mcp-remote", ""}},
		{"npx|--package=a-pkg@latest|run-it", pkgRef{"npm", "a-pkg", "latest"}},
		{"npx|-p|a-pkg|run-it", pkgRef{"npm", "a-pkg", ""}},
		{"/opt/homebrew/bin/npx|-y|a-pkg@^1.2", pkgRef{"npm", "a-pkg", "^1.2"}},
		{`C:\Program Files\nodejs\npx.cmd|-y|a-pkg`, pkgRef{"npm", "a-pkg", ""}},
		{"cmd|/c|npx|-y|a-pkg", pkgRef{"npm", "a-pkg", ""}},
		{"npx -y a-pkg@1.0.0", pkgRef{"npm", "a-pkg", "1.0.0"}},
		{"npm|exec|--|a-pkg", pkgRef{"npm", "a-pkg", ""}},
		{"pnpm|dlx|a-pkg", pkgRef{"npm", "a-pkg", ""}},
		{"bun|x|a-pkg", pkgRef{"npm", "a-pkg", ""}},
		{"bunx|a-pkg", pkgRef{"npm", "a-pkg", ""}},
		{"uvx|mcp-server-fetch==1.2.3", pkgRef{"pypi", "mcp-server-fetch", "1.2.3"}},
		{"uvx|--from|thing[cli]>=2|thing-run", pkgRef{"pypi", "thing", ">=2"}},
		{"uvx|--python|3.12|thing@latest", pkgRef{"pypi", "thing", "latest"}},
		{"uv|tool|run|thing", pkgRef{"pypi", "thing", ""}},
		{"pipx|run|--spec|thing==1.0|cmd", pkgRef{"pypi", "thing", "1.0"}},
		{"docker|run|-i|--rm|-e|TOKEN=" + secret + "|ghcr.io/github/github-mcp-server:v1", pkgRef{"docker", "ghcr.io/github/github-mcp-server", "v1"}},
		{"docker|run|--rm|localhost:5000/a/b@" + digest, pkgRef{"docker", "localhost:5000/a/b", digest}},
		{"podman|container|run|mcp/fetch", pkgRef{"docker", "mcp/fetch", ""}},

		// Not recognised: nothing is reported.
		{"node|/home/a/server.js|" + secret, pkgRef{}},
		{"uv|--directory|/x|run|server.py", pkgRef{}},
		{"npx|--unknown|" + secret + "|a-pkg", pkgRef{}},
		{"npx|-n|a-pkg|" + secret, pkgRef{}},
		{"npx|-c|run " + secret, pkgRef{}},
		{"npx|-y|https://user:" + secret + "@x.example/a.tgz", pkgRef{}},
		{"npx|-y|git+https://" + secret + "@github.com/a/b", pkgRef{}},
		{"npx|-y|./local", pkgRef{}},
		{"npx|-y|${PKG}", pkgRef{}},
		{"uvx|--from|git+https://" + secret + "@github.com/a/b|b", pkgRef{}},
		{"docker|run|--env|TOKEN=" + secret, pkgRef{}},
		{"docker|run|--odd|" + secret + "|image", pkgRef{}},
		{"podman|run|--pull|image|" + secret, pkgRef{}},
		{"docker|exec|" + secret, pkgRef{}},
		{"npx", pkgRef{}},
		{"cmd|/c|cmd|/c|npx|x", pkgRef{}},
		{"", pkgRef{}},
	}
	for _, tt := range tests {
		parts := strings.Split(tt.line, "|")
		if got := launchedPackage(parts[0], parts[1:]); got != tt.want {
			t.Errorf("%s\n got  %+v\n want %+v", tt.line, got, tt.want)
		}
	}
}

func TestEndpointHost(t *testing.T) {
	for raw, want := range map[string]string{
		"https://mcp.sentry.dev/mcp":                          "https://mcp.sentry.dev",
		"HTTP://LocalHost:3000/x?k=" + secret:                 "http://localhost:3000",
		"https://u:" + secret + "@x.example:8443/p#" + secret: "https://x.example:8443",
		"https://server.example/@owner/tool/mcp":              "https://server.example",
		"http://[::1]:80/":                                    "http://[::1]:80",
		"wss://x.example":                                     "wss://x.example",
		"https://" + secret + "/more@x.example/":              "",
		"https://" + secret + ":123/more@x.example/":          "",
		"https://${HOST}/mcp":                                 "",
		"https://{{" + secret + "}}/":                         "",
		"file:///etc/" + secret:                               "",
		secret:                                                "",
		"https://":                                            "",
		"https://x.example:" + secret + "/":                   "",
	} {
		if got := endpointHost(raw); got != want {
			t.Errorf("endpointHost(%q) = %q, want %q", raw, got, want)
		}
	}
}

// A token in every place a config can hold one is never reported.
func TestParseConfig_NoSecrets(t *testing.T) {
	config := `{
	  // VS Code and Gemini CLI allow comments
	  "inputs": [{"id": "` + secret + `", "password": true}],
	  "%s": {
	    "local": {"command": "npx", "args": ["-y", "pkg@1.0.0", "--token", "S"], "env": {"S": "S"}},
	    "raw": {"command": "/opt/S/run", "args": ["S"], "cwd": "/S"},
	    "odd-args": {"command": "npx", "args": ["-y", {"S": "S"}]},
	    "remote": {"type": "http", "url": "https://S:S@x.example/S?S=S#S", "headers": {"S": "S"}},
	    "https://u:S@y.example/S?S": {"url": "https://y.example/S"},
	    "://S": {"url": "S"},
	    "events": {"type": "sse", "url": "https://z.example/sse"}, /* trailing comma */
	    "not-an-object": "S",
	    "null": null,
	  },
	}`
	config = strings.ReplaceAll(config, `S"`, secret+`"`)
	config = strings.NewReplacer(`"S`, `"`+secret, "/S", "/"+secret, "S:S@", secret+":"+secret+"@", "?S=", "?"+secret+"=", "#S", "#"+secret, ":S@", ":"+secret+"@", "?S", "?"+secret, "://S", "://"+secret).Replace(config)

	for client, key := range map[string]string{ClientVSCode: "servers", ClientCursor: "mcpServers"} {
		items := ParseConfig(client, []byte(strings.Replace(config, "%s", key, 1)))
		assertNoLeak(t, items)
		got := map[string]Item{}
		for _, it := range items {
			if it.Kind != KindMCPServer || it.Client != client {
				t.Errorf("unexpected %+v", it)
			}
			got[it.Name] = it
		}
		if len(items) != 7 {
			t.Fatalf("%s: got %d servers, want 7: %+v", client, len(items), items)
		}
		if l := got["local"]; l.Transport != "stdio" || l.PackageName != "pkg" || l.RequestedVersion != "1.0.0" {
			t.Errorf("local: %+v", l)
		}
		if r := got["raw"]; r.Transport != "stdio" || r.PackageName != "" {
			t.Errorf("raw: %+v", r)
		}
		if r := got["remote"]; r.Transport != "http" || r.EndpointHost != "https://x.example" {
			t.Errorf("remote: %+v", r)
		}
		if e := got["events"]; e.Transport != "sse" || e.EndpointHost != "https://z.example" {
			t.Errorf("events: %+v", e)
		}
		if _, ok := got["https://y.example"]; !ok {
			t.Errorf("a URL as the name should be cut to its host: %+v", items)
		}
	}
}

func TestParseConfig_ClientDifferences(t *testing.T) {
	one := func(client, entry string) Item {
		t.Helper()
		items := ParseConfig(client, []byte("\xef\xbb\xbf"+`{"mcpServers":{"a":`+entry+`}}`))
		if len(items) != 1 {
			t.Fatalf("%s %s: got %+v", client, entry, items)
		}
		return items[0]
	}
	for _, tt := range []struct{ client, entry, transport string }{
		{ClientGemini, `{"url":"https://x.example"}`, "sse"},
		{ClientGemini, `{"httpUrl":"https://x.example"}`, "http"},
		{ClientCline, `{"url":"https://x.example"}`, "sse"},
		{ClientCline, `{"url":"https://x.example","type":"streamableHttp"}`, "http"},
		{ClientWindsurf, `{"serverUrl":"https://x.example"}`, "http"},
		{ClientCursor, `{"url":"https://x.example"}`, "http"},
		{ClientClaudeCode, `{"url":"wss://x.example","type":"ws"}`, ""},
	} {
		it := one(tt.client, tt.entry)
		if it.Transport != tt.transport || !strings.HasSuffix(it.EndpointHost, "://x.example") {
			t.Errorf("%s %s: got %+v, want transport %q", tt.client, tt.entry, it, tt.transport)
		}
	}
	for _, bad := range []string{``, `[`, `[]`, `null`, `{}`, `{"mcpServers":[]}`, `{"mcpServers":null}`} {
		if items := ParseConfig(ClientCursor, []byte(bad)); len(items) != 0 {
			t.Errorf("%q: got %+v", bad, items)
		}
	}
}

func TestParseClaudeCode(t *testing.T) {
	user, projects := ParseClaudeCode([]byte(`{"oauthAccount":{"x":"` + secret + `"},
	  "mcpServers":{"mine":{"command":"uvx","args":["thing"]}},
	  "projects":{"/home/a/app":{"history":["` + secret + `"],"mcpServers":{"local":{"type":"http","url":"https://x.example/` + secret + `"}}},
	              "/home/a/none":{"mcpServers":{}},"/home/a/odd":7}}`))
	if len(user) != 1 || user[0].Name != "mine" || user[0].PackageName != "thing" {
		t.Errorf("user: %+v", user)
	}
	if len(projects) != 1 || len(projects["/home/a/app"]) != 1 {
		t.Fatalf("projects: %+v", projects)
	}
	assertNoLeak(t, projects["/home/a/app"])
}

func TestParseCodex(t *testing.T) {
	config := `model = "gpt"
notes = """
[mcp_servers.fake]
command = "npx"
"""
[mcp_servers.docs] # a comment
command = "npx"
args = ["-y", "@scope/docs@1.2.3", # first
  "--token", "TOKEN",
]
env = { TOKEN = "TOKEN" }

[mcp_servers.docs.env]
command = "TOKEN"
url = "https://TOKEN.example"

[mcp_servers."with space"]
url = 'https://u:TOKEN@x.example/TOKEN'
bearer_token_env_var = "TOKEN"
[mcp_servers."with space".http_headers]
Authorization = "TOKEN"
[mcp_servers.broken]
command = "npx"
args = ["-y", 7, "TOKEN"]
[[profiles]]
command = "TOKEN"
`
	config = strings.ReplaceAll(config, "TOKEN", secret)
	for name, body := range map[string]string{"LF": config, "CRLF": strings.ReplaceAll(config, "\n", "\r\n")} {
		items := ParseCodex([]byte(body))
		assertNoLeak(t, items)
		if len(items) != 3 {
			t.Fatalf("%s: got %+v", name, items)
		}
		d, w, b := items[0], items[1], items[2]
		if d.Name != "docs" || d.Client != ClientCodex || d.PackageName != "@scope/docs" || d.RequestedVersion != "1.2.3" {
			t.Errorf("%s docs: %+v", name, d)
		}
		if w.Name != "with space" || w.EndpointHost != "https://x.example" || w.Transport != "http" {
			t.Errorf("%s with space: %+v", name, w)
		}
		if b.Name != "broken" || b.Transport != "stdio" || b.PackageName != "" {
			t.Errorf("%s broken: %+v", name, b)
		}
	}
}

// Any user can write the files the service reads, so a crafted one must not
// keep it busy.
func TestParseCodex_LinearOnCraftedInput(t *testing.T) {
	for _, unit := range []string{`"\`, `'`, `x`, `",`, "[\n"} {
		start := time.Now()
		ParseCodex([]byte("[mcp_servers.a]\nargs = [" + strings.Repeat(unit, (4<<20)/len(unit))))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%q repeated: took %s", unit, d)
		}
	}
}

func TestParseSkillLock(t *testing.T) {
	for _, version := range []string{`1`, `3`, `99`, `"next"`} {
		items, ok := ParseSkillLock([]byte(`{"version":` + version + `,"skills":{
		  "react":{"source":"vercel-labs/agent-skills","sourceType":"github","ref":"main","skillPath":"skills/react/SKILL.md"},
		  "mine":{"source":"/Users/alice/` + secret + `","sourceType":"local"},
		  "rel":{"source":"private/` + secret + `","sourceType":"local"},
		  "git":{"source":"https://u:` + secret + `@git.example/a/b.git","sourceType":"git","ref":"a b"},
		  "site":{"source":"mintlify.com","sourceType":"well-known"},
		  "odd":7}}`))
		if !ok || len(items) != 5 {
			t.Fatalf("version %s: ok=%v %+v", version, ok, items)
		}
		assertNoLeak(t, items)
		var got []string
		for _, it := range items {
			got = append(got, fmt.Sprintf("%s|%s|%s|%s", it.Name, it.Source, it.SourceType, it.Ref))
		}
		want := []string{"git||git|", "mine||local|", "react|vercel-labs/agent-skills|github|main", "rel||local|", "site|mintlify.com|well-known|"}
		if !slices.Equal(got, want) {
			t.Errorf("version %s\n got  %q\n want %q", version, got, want)
		}
	}
	for _, bad := range []string{``, `{}`, `{"skills":[]}`, `[]`} {
		if _, ok := ParseSkillLock([]byte(bad)); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSkillFolder(t *testing.T) {
	for name, want := range map[string]string{"react": "react", "React Best Practices!": "react-best-practices", "../x": "x"} {
		if got := SkillFolder(name); got != want {
			t.Errorf("SkillFolder(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestNormalize(t *testing.T) {
	ok := Item{Kind: KindMCPServer, Client: ClientCursor, Name: "b", Location: "/x", Scope: ScopeGlobal, RequestedVersion: "2"}
	older, project, badUser := ok, ok, ok
	older.RequestedVersion = "1"
	project.Scope = ScopeProject
	badUser.Name, badUser.User = "a", "x\x00"
	noName, nul, long := ok, ok, ok
	noName.Name, nul.Name, long.Location = " ", "a\x00b", strings.Repeat("x", maxLocationLen+1)

	got := Normalize([]Item{ok, older, project, badUser, noName, nul, long})
	if len(got) != 3 || got[0].Name != "a" || got[0].User != "" || got[1] != ok || got[2] != project {
		t.Errorf("got %+v", got)
	}
}
