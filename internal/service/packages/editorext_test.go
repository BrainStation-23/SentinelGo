package packages

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
)

func TestCollectEditorExtensions(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	ext := func(editor, folder, body string) {
		write(t, filepath.Join(home, editor, "extensions", folder, "package.json"), body)
	}
	// The folder is lower-case; the id keeps the publisher's case.
	ext(".vscode", "codeinklingon.git-worktree-menu-1.0.9", `{"name":"git-worktree-menu","publisher":"CodeInKlingon","version":"1.0.9"}`)
	ext(".vscode", "rust-lang.rust-analyzer-0.3.2-darwin-arm64", `{"name":"rust-analyzer","publisher":"rust-lang","version":"0.3.2"}`)
	ext(".vscode", "old.gone-1.0.0", `{"name":"gone","publisher":"old","version":"1.0.0"}`)
	ext(".vscode", "bad.json-1.0.0", `{`)
	ext(".vscode", "no.publisher-1.0.0", `{"name":"x","version":"1.0.0"}`)
	write(t, filepath.Join(home, ".vscode", "extensions", "empty.dir-1.0.0", "README.md"), "")
	write(t, filepath.Join(home, ".vscode", "extensions", ".obsolete"), `{"old.gone-1.0.0":true}`)
	write(t, filepath.Join(home, ".vscode", "extensions", "extensions.json"), `[]`)
	ext(filepath.Join(".vscode", "extensions", "rust-lang.rust-analyzer-0.3.2-darwin-arm64", "node_modules"), "x", `{"name":"x","publisher":"y","version":"1.0.0"}`)
	ext(".cursor", "a.b-2.0.0", `{"name":"b","publisher":"a","version":"2.0.0"}`)
	ext(".windsurf", "a.b-2.0.0", `{"name":"b","publisher":"a","version":"2.0.0"}`)
	ext(".vscode-oss", "a.b-2.0.0", `{"name":"b","publisher":"a","version":"2.0.0"}`)

	pinRoots(t, filepath.Join(home, "none"), []string{home}, nil)
	pkgs, complete := CollectGlobal(context.Background(), nil)
	if !complete {
		t.Error("complete = false: a broken extension must not stop removed ones from being retired")
	}
	var got []string
	for _, p := range pkgs {
		if p.Ecosystem != EcosystemVSCode || p.Scope != ScopeGlobal || p.User != "alice" {
			t.Errorf("unexpected row %+v", p)
		}
		rel, _ := filepath.Rel(home, p.Location)
		got = append(got, filepath.ToSlash(rel)+" "+p.Name+"@"+p.Version)
	}
	slices.Sort(got)
	want := []string{
		".cursor/extensions/a.b-2.0.0 a.b@2.0.0",
		".vscode-oss/extensions/a.b-2.0.0 a.b@2.0.0",
		".vscode/extensions/codeinklingon.git-worktree-menu-1.0.9 CodeInKlingon.git-worktree-menu@1.0.9",
		".vscode/extensions/rust-lang.rust-analyzer-0.3.2-darwin-arm64 rust-lang.rust-analyzer@0.3.2",
		".windsurf/extensions/a.b-2.0.0 a.b@2.0.0",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// A server that doesn't list the ecosystem gets none, and the folders
// aren't read at all.
func TestCollectEditorExtensions_NotAccepted(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".vscode", "extensions", "a.b-1.0.0", "package.json"), `{"name":"b","publisher":"a","version":"1.0.0"}`)
	pinRoots(t, filepath.Join(home, "none"), []string{home}, nil)
	for name, s := range map[string]Settings{"older server": {}, "without vscode": {Ecosystems: []string{EcosystemNPM}}} {
		if pkgs, _ := CollectGlobal(context.Background(), s.Accepts); len(pkgs) != 0 {
			t.Errorf("%s: got %+v", name, pkgs)
		}
	}
}

func FuzzParseEditorExtension(f *testing.F) {
	f.Add([]byte(`{"name":"b","publisher":"a","version":"1.0.0"}`))
	f.Add([]byte(`{"name":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if id, v, ok := parseEditorExtension(data); ok && (len(id) < 3 || v == "") {
			t.Fatalf("ok with an empty field: %q %q", id, v)
		}
	})
}
