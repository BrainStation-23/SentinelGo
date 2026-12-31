package packages

import (
	"context"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The layouts are those npm 11 and uv 0.9 leave after `npx -y cowsay` and
// `uvx pycowsay` (#738).
func TestCollectGlobal_RunCaches(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	var npx, uvx string
	for _, r := range homeRoots() {
		switch r.kind {
		case kindNpxCache:
			npx = filepath.Join(home, strings.ReplaceAll(r.rel, "*", "8f497369b2d6166e"))
		case kindUvxCache:
			uvx = filepath.Join(home, strings.ReplaceAll(strings.ReplaceAll(r.rel, "python*", "python3.13"), "*", "u8c0rrgi852lQjmO"))
		}
	}
	if npx == "" || uvx == "" {
		t.Fatalf("no run caches on %s", runtime.GOOS)
	}
	write(t, filepath.Join(npx, "cowsay", "package.json"), `{"name":"cowsay","version":"1.6.0"}`)
	write(t, filepath.Join(npx, "@scope", "mcp", "package.json"), `{"name":"@scope/mcp","version":"2.0.0"}`)
	write(t, filepath.Join(uvx, "pycowsay-0.0.0.2.dist-info", "METADATA"), "Name: pycowsay\nVersion: 0.0.0.2\n")

	pinRoots(t, filepath.Join(home, "none"), []string{home}, homeRoots())
	pkgs, complete := CollectGlobal(context.Background(), nil)
	if !complete {
		t.Error("complete = false")
	}
	var got []string
	for _, p := range pkgs {
		if p.Scope != ScopeCache || p.User != "alice" {
			t.Errorf("scope %q user %q, want cache, alice: %+v", p.Scope, p.User, p)
		}
		got = append(got, p.Ecosystem+" "+p.Name+"@"+p.Version)
	}
	slices.Sort(got)
	want := []string{"npm @scope/mcp@2.0.0", "npm cowsay@1.6.0", "pypi pycowsay@0.0.0.2"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
