package packages

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

// editorDirs are the folders in a user's home where VS Code and the editors
// built on it keep their data, on every OS. The -server ones are for remote
// development.
var editorDirs = []string{
	".vscode", ".vscode-insiders", ".vscode-server", ".vscode-server-insiders",
	".cursor", ".cursor-server",
	".windsurf", ".windsurf-server",
	".vscode-oss", ".vscodium", ".vscodium-server", // VSCodium
}

func editorExtRoots() []homeRoot {
	roots := make([]homeRoot, len(editorDirs))
	for i, d := range editorDirs {
		roots[i] = homeRoot{kindEditorExt, filepath.Join(d, "extensions")}
	}
	return roots
}

// parseEditorExtension returns the id (publisher.name) and version from an
// extension's package.json. The id keeps the publisher's own case: advisory
// databases look it up case-sensitively, and the folder name is lower-cased.
func parseEditorExtension(data []byte) (id, version string, ok bool) {
	var m struct {
		Name      string `json:"name"`
		Publisher string `json:"publisher"`
		Version   string `json:"version"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return "", "", false
	}
	version = strings.TrimSpace(m.Version)
	if !nameChars(m.Publisher, "-_") || !nameChars(m.Name, "-_.") || !nameChars(version, "-+._") {
		return "", "", false
	}
	return m.Publisher + "." + m.Name, version, true
}

// collectEditorExtensions reports the extensions in an editor's extensions
// folder: <publisher>.<name>-<version>[-<platform>]/package.json (#739). The
// packages an extension bundles in its own node_modules aren't reported.
func (s *scan) collectEditorExtensions(dir, user string) {
	names := s.subdirs(dir)
	if len(names) == 0 {
		return
	}
	// Uninstalled or replaced extensions stay on disk until the editor
	// restarts; .obsolete lists their folders.
	var obsolete map[string]bool
	if data, ok := s.readFile(filepath.Join(dir, ".obsolete")); ok {
		_ = json.Unmarshal(data, &obsolete)
	}
	for _, name := range names {
		if obsolete[name] {
			continue
		}
		folder := filepath.Join(dir, name)
		data, ok := s.readFile(filepath.Join(folder, "package.json"))
		if !ok {
			continue
		}
		if id, version, ok := parseEditorExtension(data); ok {
			s.add(Package{Ecosystem: EcosystemVSCode, Name: id, Version: version,
				Scope: ScopeGlobal, Location: folder, User: user})
		}
	}
}
