package packages

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/service/aitools"
)

const mcpJSON = `{"mcpServers":{"srv":{"command":"npx","args":["-y","pkg@1.0.0"],"env":{"T":"SECRETt0k3n"}}}}`

func toolRows(base string, items []aitools.Item) []string {
	rows := make([]string, 0, len(items))
	for _, it := range aitools.Normalize(items) {
		rel, _ := filepath.Rel(base, it.Location)
		rows = append(rows, strings.Join([]string{it.Client, it.Name, it.Scope, it.User, filepath.ToSlash(rel)}, " "))
	}
	slices.Sort(rows)
	return rows
}

func TestCollectTools_UserConfigs(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	var want []string
	for _, c := range homeMCPConfigs() {
		rel := strings.ReplaceAll(c.rel, "*", "x")
		body := mcpJSON
		if c.client == aitools.ClientCodex {
			body = "[mcp_servers.srv]\ncommand = \"npx\"\n"
		}
		write(t, filepath.Join(home, filepath.FromSlash(rel)), body)
		want = append(want, c.client+" srv global alice "+rel)
	}
	app := filepath.Join(home, "app")
	write(t, filepath.Join(home, ".claude.json"),
		strings.TrimSuffix(mcpJSON, "}")+`,"projects":{"`+filepath.ToSlash(app)+`":`+mcpJSON+`}}`)
	want = append(want, "claude_code srv global alice .claude.json", "claude_code srv project alice app")
	slices.Sort(want)

	pinRoots(t, filepath.Join(home, "none"), []string{home}, nil)
	items, complete := CollectTools(context.Background())
	if got := toolRows(home, items); !complete || !slices.Equal(got, want) {
		t.Errorf("complete=%v\n got  %q\n want %q", complete, got, want)
	}
}

func TestCollectTools_Skills(t *testing.T) {
	home := filepath.Join(t.TempDir(), "bob")
	write(t, filepath.Join(home, ".agents", ".skill-lock.json"),
		`{"version":3,"skills":{"React Tips":{"source":"o/r","sourceType":"github"}}}`)
	write(t, filepath.Join(home, ".agents", "skills", "react-tips", "SKILL.md"), "x") // the locked one
	write(t, filepath.Join(home, ".claude", "skills", "react-tips", "SKILL.md"), "x") // its copy
	write(t, filepath.Join(home, ".claude", "skills", "mine", "SKILL.md"), "SECRETt0k3n")
	write(t, filepath.Join(home, ".claude", "skills", "not-a-skill", "README.md"), "x")
	write(t, filepath.Join(home, ".claude", "skills", "file"), "x")
	write(t, filepath.Join(home, ".codex", "skills", ".system", "SKILL.md"), "x")
	write(t, filepath.Join(home, ".gemini"), "a file where a folder is expected")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(home, ".claude", "skills", "mine"), filepath.Join(home, ".claude", "skills", "linked")); err != nil {
			t.Fatal(err)
		}
	}
	pinRoots(t, filepath.Join(home, "none"), []string{home}, nil)
	items, complete := CollectTools(context.Background())
	want := []string{" React Tips global bob .agents/.skill-lock.json", "claude_code mine global bob .claude/skills/mine"}
	if got := toolRows(home, items); !complete || !slices.Equal(got, want) {
		t.Errorf("complete=%v\n got  %q\n want %q", complete, got, want)
	}
	for _, it := range items {
		if it.Name == "mine" && it.SourceType != "unknown" {
			t.Errorf("a skill without a lock file: %+v", it)
		}
	}
}

func TestCollectTools_UnreadableIsIncomplete(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".cursor", "mcp.json")
	write(t, path, "")
	if err := os.Truncate(path, maxToolConfigBytes+1); err != nil {
		t.Fatal(err)
	}
	pinRoots(t, filepath.Join(home, "none"), []string{home}, nil)
	if items, complete := CollectTools(context.Background()); complete || len(items) != 0 {
		t.Errorf("complete=%v items=%+v, want an incomplete, empty result", complete, items)
	}
}

func TestDefaultCollector_ProjectTools(t *testing.T) {
	alice := filepath.Join(t.TempDir(), "alice")
	app := filepath.Join(alice, "code", "app")
	for _, rel := range []string{".mcp.json", ".cursor/mcp.json", ".gemini/settings.json"} {
		write(t, filepath.Join(app, filepath.FromSlash(rel)), mcpJSON)
	}
	write(t, filepath.Join(app, ".vscode", "mcp.json"), `{"servers":{"srv":{"url":"https://x.example/p"}}}`)
	write(t, filepath.Join(app, "skills-lock.json"), `{"version":1,"skills":{"react":{"source":"o/r","sourceType":"github"}}}`)
	write(t, filepath.Join(app, ".claude", "skills", "react", "SKILL.md"), "x")
	write(t, filepath.Join(app, ".claude", "skills", "own", "SKILL.md"), "x")
	write(t, filepath.Join(app, "package-lock.json"), lockV3)
	write(t, filepath.Join(alice, ".cursor", "mcp.json"), mcpJSON) // the user's own, not a project's
	pinRoots(t, filepath.Join(alice, "none"), []string{alice}, nil)

	user := []string{"cursor srv global alice .cursor/mcp.json"}
	project := []string{
		" react project alice code/app/skills-lock.json",
		"claude_code own project alice code/app/.claude/skills/own",
		"claude_code srv project alice code/app/.mcp.json",
		"cursor srv global alice .cursor/mcp.json",
		"cursor srv project alice code/app/.cursor/mcp.json",
		"gemini srv project alice code/app/.gemini/settings.json",
		"vscode srv project alice code/app/.vscode/mcp.json",
	}
	for name, tt := range map[string]struct {
		s     Settings
		tools []string
		pkgs  int
	}{
		"both":                {Settings{Enabled: true, AITools: true, ProjectScan: true, MaxDepth: 6}, project, 1},
		"tools only":          {Settings{AITools: true, ProjectScan: true, MaxDepth: 6}, project, 0},
		"no project scan":     {Settings{AITools: true}, user, 0},
		"packages only (old)": {Settings{Enabled: true, ProjectScan: true, MaxDepth: 6}, []string{}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c := DefaultCollector()(context.Background(), tt.s)
			if got := toolRows(alice, c.Tools); !slices.Equal(got, tt.tools) {
				t.Errorf("tools\n got  %q\n want %q", got, tt.tools)
			}
			if len(c.Packages) != tt.pkgs || !c.Complete || !c.ToolsComplete {
				t.Errorf("packages=%d complete=%v toolsComplete=%v", len(c.Packages), c.Complete, c.ToolsComplete)
			}
		})
	}
}

type fakeTools struct {
	uploads []ToolUpload
	err     error
}

func (f *fakeTools) EnqueueTools(_ context.Context, u ToolUpload) error {
	f.uploads = append(f.uploads, u)
	return f.err
}

func toolHarness(s Settings, c Collection) (*Syncer, *fakeEnqueuer, *fakeTools, *time.Time) {
	clock := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	enq, tools := &fakeEnqueuer{}, &fakeTools{}
	s.Version = "v1"
	sy := NewSyncer(&fakeSettings{settings: s}, enq, func(context.Context, Settings) Collection { return c }, nil)
	sy.SetToolEnqueuer(tools)
	sy.now = func() time.Time { return clock }
	return sy, enq, tools, &clock
}

func TestSyncer_Tools(t *testing.T) {
	ctx := context.Background()
	c := Collection{Packages: manyPackages(2, 5), Complete: true, ToolsComplete: true,
		Tools: []aitools.Item{{Kind: aitools.KindMCPServer, Name: "a", Location: "/x", Scope: aitools.ScopeGlobal}}}

	// Tools alone: packages stay off.
	s, enq, tools, clock := toolHarness(Settings{AITools: true}, c)
	for range 2 {
		if err := s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		*clock = clock.Add(7 * time.Hour)
	}
	if len(enq.uploads) != 0 || len(tools.uploads) != 1 {
		t.Fatalf("%d package and %d tool uploads, want 0 and 1 (unchanged isn't sent again)", len(enq.uploads), len(tools.uploads))
	}
	if u := tools.uploads[0]; u.Snapshot != snapshotFull || u.SnapshotID == "" || len(u.Items) != 1 {
		t.Errorf("upload = %+v", u)
	}
	if res, err := s.SyncNow(ctx); err != nil || res.Enabled || !res.ToolsEnabled || res.Tools != 1 || len(tools.uploads) != 2 {
		t.Errorf("SyncNow = %+v, %v with %d uploads", res, err, len(tools.uploads))
	}

	// Off, the default: none are sent, even if they were collected.
	s, enq, tools, _ = toolHarness(Settings{Enabled: true}, c)
	if _, err := s.SyncNow(ctx); err != nil || len(tools.uploads) != 0 || len(enq.uploads) != 1 {
		t.Errorf("tools off: err=%v, %d tool uploads", err, len(tools.uploads))
	}

	// One failing doesn't hold back the other, and is tried again.
	s, enq, tools, clock = toolHarness(Settings{Enabled: true, AITools: true}, c)
	tools.err = errors.New("down")
	if err := s.Tick(ctx); err == nil || len(enq.uploads) != 1 {
		t.Errorf("err=%v, %d package uploads", err, len(enq.uploads))
	}
	tools.err = nil
	*clock = clock.Add(7 * time.Hour)
	if err := s.Tick(ctx); err != nil || len(tools.uploads) != 2 || len(enq.uploads) != 1 {
		t.Errorf("retry: err=%v, %d tool and %d package uploads", err, len(tools.uploads), len(enq.uploads))
	}

	// Incomplete: a delta, so nothing is retired; nothing at all when empty.
	c.ToolsComplete = false
	s, _, tools, _ = toolHarness(Settings{AITools: true}, c)
	if res, err := s.SyncNow(ctx); err != nil || res.Complete || len(tools.uploads) != 1 || tools.uploads[0].Snapshot != snapshotDelta {
		t.Errorf("incomplete: %+v %v %+v", res, err, tools.uploads)
	}
	c.Tools = nil
	s, _, tools, _ = toolHarness(Settings{AITools: true}, c)
	if _, err := s.SyncNow(ctx); err != nil || len(tools.uploads) != 0 {
		t.Errorf("incomplete and empty: %v, %d uploads", err, len(tools.uploads))
	}
}

// Without a tool uploader the server's setting is ignored.
func TestSyncer_ToolsWithoutUploader(t *testing.T) {
	s := NewSyncer(&fakeSettings{settings: Settings{Version: "v", AITools: true}}, &fakeEnqueuer{},
		func(context.Context, Settings) Collection { t.Error("collected"); return Collection{} }, nil)
	if res, err := s.SyncNow(context.Background()); err != nil || res.ToolsEnabled {
		t.Errorf("%+v, %v", res, err)
	}
}

func TestEnqueueTools_Payload(t *testing.T) {
	r := &fakeRPC{resp: `{"success":true,"enqueued":true}`}
	c := NewClient(func() RPC { return r })
	if err := c.EnqueueTools(context.Background(), ToolUpload{Snapshot: snapshotFull, SnapshotID: "id",
		Items: []aitools.Item{{Kind: "mcp_server", Name: "a", Client: "cursor", Transport: "http",
			EndpointHost: "https://x.example", Scope: "global", Location: "/x"}}}); err != nil {
		t.Fatal(err)
	}
	want := `{"payload":{"snapshot":"full","snapshot_id":"id","items":[{"kind":"mcp_server","name":"a","client":"cursor",` +
		`"transport":"http","endpoint_host":"https://x.example","scope":"global","location":"/x"}]}}`
	if r.fn != "agent_enqueue_ai_tools" || paramsJSON(t, r.params) != want {
		t.Errorf("call = %s\n%s\nwant\n%s", r.fn, paramsJSON(t, r.params), want)
	}
	if err := c.EnqueueTools(context.Background(), ToolUpload{Snapshot: snapshotFull}); err != nil || !strings.Contains(paramsJSON(t, r.params), `"items":[]`) {
		t.Errorf("an empty inventory must be an array: %v %s", err, paramsJSON(t, r.params))
	}
}
