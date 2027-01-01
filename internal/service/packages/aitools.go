package packages

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"sentinelgo/internal/service/aitools"
)

// maxToolConfigBytes caps one config file. Claude Code's ~/.claude.json holds
// its whole state and can reach a few MB.
const maxToolConfigBytes = 16 << 20

// mcpConfig is a config file with MCP servers. rel is relative to a home or
// project folder and may hold * in a path segment.
type mcpConfig struct {
	client string
	rel    string
	parse  func(client string, data []byte) []aitools.Item
}

func parseCodex(_ string, data []byte) []aitools.Item { return aitools.ParseCodex(data) }

// homeMCPConfigs are the user-level configs.
func homeMCPConfigs() []mcpConfig {
	configs := []mcpConfig{
		{aitools.ClientCursor, ".cursor/mcp.json", aitools.ParseConfig},
		{aitools.ClientWindsurf, ".codeium/windsurf/mcp_config.json", aitools.ParseConfig},
		{aitools.ClientCopilot, ".copilot/mcp-config.json", aitools.ParseConfig},
		{aitools.ClientCline, ".cline/data/settings/cline_mcp_settings.json", aitools.ParseConfig},
		{aitools.ClientGemini, ".gemini/settings.json", aitools.ParseConfig},
		{aitools.ClientCodex, ".codex/config.toml", parseCodex},
		{aitools.ClientClaudeDesktop, appData + "/Claude/claude_desktop_config.json", aitools.ParseConfig},
	}
	if storeClaude != "" {
		configs = append(configs, mcpConfig{aitools.ClientClaudeDesktop, storeClaude, aitools.ParseConfig})
	}
	for _, code := range []string{"Code", "Code - Insiders"} {
		user := appData + "/" + code + "/User/"
		configs = append(configs,
			mcpConfig{aitools.ClientVSCode, user + "mcp.json", aitools.ParseConfig},
			mcpConfig{aitools.ClientVSCode, user + "profiles/*/mcp.json", aitools.ParseConfig},
			mcpConfig{aitools.ClientCline, user + "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", aitools.ParseConfig})
	}
	return configs
}

// projectMCPConfigs are the configs kept in a project folder. All but
// .mcp.json are in folders the project walk doesn't enter.
var projectMCPConfigs = []mcpConfig{
	{aitools.ClientClaudeCode, ".mcp.json", aitools.ParseConfig},
	{aitools.ClientCursor, ".cursor/mcp.json", aitools.ParseConfig},
	{aitools.ClientVSCode, ".vscode/mcp.json", aitools.ParseConfig},
	{aitools.ClientGemini, ".gemini/settings.json", aitools.ParseConfig},
	{aitools.ClientCodex, ".codex/config.toml", parseCodex},
}

// skillDirs hold a folder with a SKILL.md for each skill, in a home or a
// project. Several tools share .agents/skills.
var skillDirs = []struct{ client, rel string }{
	{"", ".agents/skills"},
	{aitools.ClientClaudeCode, ".claude/skills"},
	{aitools.ClientCodex, ".codex/skills"},
	{aitools.ClientCursor, ".cursor/skills"},
	{aitools.ClientGemini, ".gemini/skills"},
}

// Lock files of the skills CLI.
var (
	homeSkillLocks    = []string{".agents/.skill-lock.json", ".local/state/skills/.skill-lock.json"}
	projectSkillLocks = []string{"skills-lock.json"}
)

// toolScan collects the MCP servers and agent skills of a run. complete turns
// false when a file that exists couldn't be read.
type toolScan struct {
	items    []aitools.Item
	complete bool
}

// CollectTools returns the MCP servers and agent skills set up for each user,
// and whether every file that exists could be read.
func CollectTools(ctx context.Context) (items []aitools.Item, complete bool) {
	t := toolScan{complete: true}
	for _, home := range userHomeDirs() {
		if ctx.Err() != nil {
			return t.items, false
		}
		user := filepath.Base(home)
		for _, c := range homeMCPConfigs() {
			t.config(home, c, aitools.ScopeGlobal, user)
		}
		t.claudeCode(filepath.Join(home, ".claude.json"), user)
		t.skills(home, homeSkillLocks, aitools.ScopeGlobal, user)
	}
	return t.items, t.complete
}

func (t *toolScan) add(items []aitools.Item, scope, location, user string) {
	for _, it := range items {
		it.Scope, it.Location, it.User = scope, location, user
		t.items = append(t.items, it)
	}
}

func (t *toolScan) config(base string, c mcpConfig, scope, user string) {
	path := filepath.Join(base, filepath.FromSlash(c.rel))
	paths := []string{path}
	if strings.Contains(c.rel, "*") {
		paths, _ = filepath.Glob(path)
	}
	for _, p := range paths {
		if data, ok := t.read(p); ok {
			t.add(c.parse(c.client, data), scope, p, user)
		}
	}
}

// claudeCode reads ~/.claude.json. The location of a server the user added
// for one project is that project's folder, as the file has many of them.
func (t *toolScan) claudeCode(path, user string) {
	data, ok := t.read(path)
	if !ok {
		return
	}
	servers, projects := aitools.ParseClaudeCode(data)
	t.add(servers, aitools.ScopeGlobal, path, user)
	for project, items := range projects {
		t.add(items, aitools.ScopeProject, project, user)
	}
}

// skills reports the skills under base: those in a lock file, then the
// folders no lock file lists. A link is the installed copy of a skill kept
// elsewhere (the skills CLI links .claude/skills to .agents/skills), so it is
// skipped.
func (t *toolScan) skills(base string, locks []string, scope, user string) {
	known := map[string]bool{}
	for _, rel := range locks {
		path := filepath.Join(base, filepath.FromSlash(rel))
		data, ok := t.read(path)
		if !ok {
			continue
		}
		items, _ := aitools.ParseSkillLock(data)
		for _, it := range items {
			known[it.Name], known[aitools.SkillFolder(it.Name)] = true, true
		}
		t.add(items, scope, path, user)
	}
	for _, d := range skillDirs {
		dir := filepath.Join(base, filepath.FromSlash(d.rel))
		for _, name := range t.skillFolders(dir) {
			if !known[name] {
				t.add([]aitools.Item{aitools.LooseSkill(d.client, name)}, scope, filepath.Join(dir, name), user)
			}
		}
	}
}

// skillFolders returns the names of the folders in dir that hold a SKILL.md.
func (t *toolScan) skillFolders(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.complete = t.complete && missing(err)
		return nil
	}
	var names []string
	for _, e := range entries[:min(len(entries), maxDirEntries)] {
		if !isDir(e) || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if info, err := os.Lstat(filepath.Join(dir, e.Name(), "SKILL.md")); err == nil && info.Mode().IsRegular() {
			names = append(names, e.Name())
		}
	}
	return names
}

// missing reports whether err means there is nothing at the path, including
// that a folder on the way to it is a file.
func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// read reads a config file. Only that it failed is recorded: neither the
// content nor an error that could quote it is ever logged.
func (t *toolScan) read(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !missing(err) {
			t.complete = false
		}
		return nil, false
	}
	if !info.Mode().IsRegular() || placeholder(info) {
		return nil, false // a link, a pipe, or a file only in the cloud
	}
	data, err := readLimited(path, maxToolConfigBytes)
	if err != nil {
		t.complete = false
		return nil, false
	}
	return data, true
}

// visitTools reads the MCP configs and skills of one project folder. A user's
// home is left out except for .mcp.json: its dot folders are the user's own
// settings, which CollectTools reads.
func (p *projectScanner) visitTools(dir string, entries []os.DirEntry, user string) {
	present := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.Type().IsRegular() || isDir(e) {
			present[e.Name()] = true
		}
	}
	home := slices.ContainsFunc(p.homes, func(h string) bool { return filepath.Clean(h) == dir })
	t := toolScan{complete: true}
	hasSkills := present["skills-lock.json"]
	for _, c := range projectMCPConfigs {
		top, _, nested := strings.Cut(c.rel, "/")
		if !present[top] || (home && nested) {
			continue
		}
		t.config(dir, c, aitools.ScopeProject, user)
	}
	for _, d := range skillDirs {
		top, _, _ := strings.Cut(d.rel, "/")
		hasSkills = hasSkills || present[top]
	}
	if hasSkills && !home {
		t.skills(dir, projectSkillLocks, aitools.ScopeProject, user)
	}
	if !t.complete {
		p.errors++
	}
	p.tools = append(p.tools, t.items...)
}
