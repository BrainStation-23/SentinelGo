package procinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"sentinelgo/internal/config"
)

func fakeVersion(t *testing.T) *[]string {
	t.Helper()
	var ran []string
	old := runVersion
	runVersion = func(path string) string {
		ran = append(ran, path)
		return "v1.2.3"
	}
	t.Cleanup(func() { runVersion = old })
	return &ran
}

func installedForTest() string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\SentinelGo\sentinelgo.exe`
	}
	return "/opt/sentinelgo/sentinelgo"
}

func TestSelectAgents_KeepsOnlyInstalledRootOwned(t *testing.T) {
	ran := fakeVersion(t)
	inst := installedForTest()
	lure := filepath.Join(t.TempDir(), "sentinelgo")
	cands := []candidate{
		{pid: 10, exe: inst, ownerOK: true},
		{pid: 11, exe: lure, ownerOK: true},  // the #580 lure: wrong executable
		{pid: 12, exe: inst, ownerOK: false}, // the installed binary run by a user
		{pid: 13, exe: "", ownerOK: true},    // executable unreadable
		{pid: 14, exe: inst, ownerOK: true},
		{pid: 99, exe: inst, ownerOK: true}, // this process
	}
	got := selectAgents(cands, []string{inst}, "", 99)
	if len(got) != 2 || got[0].PID != 10 || got[1].PID != 14 {
		t.Fatalf("selectAgents = %+v, want PIDs 10 and 14", got)
	}
	for _, p := range got {
		if p.Version != "v1.2.3" || p.Status != "Running" {
			t.Errorf("process %+v: want version v1.2.3, status Running", p)
		}
	}
	if len(*ran) != 1 || (*ran)[0] != inst {
		t.Errorf("version runs = %v, want one run of %s", *ran, inst)
	}
}

func TestSelectAgents_SelfExeUsesBuildVersion(t *testing.T) {
	ran := fakeVersion(t)
	old := config.Version
	config.Version = "v7.7.7"
	t.Cleanup(func() { config.Version = old })

	self := filepath.Join(t.TempDir(), "sentinelgo")
	got := selectAgents([]candidate{{pid: 5, exe: self, ownerOK: true}}, nil, self, 1)
	if len(got) != 1 || got[0].Version != "v7.7.7" {
		t.Fatalf("selectAgents = %+v, want the build version", got)
	}
	if len(*ran) != 0 {
		t.Errorf("ran %v; the running binary's own version needs no subprocess", *ran)
	}
}

func TestSelectAgents_PlatformPathRules(t *testing.T) {
	fakeVersion(t)
	inst := installedForTest()
	var exe string
	switch runtime.GOOS {
	case "linux":
		exe = inst + " (deleted)" // the agent after a self-update replaced the file
	case "windows":
		exe = `c:\program files\sentinelgo\SENTINELGO.EXE`
	default:
		t.Skip("no special path rule on " + runtime.GOOS)
	}
	got := selectAgents([]candidate{{pid: 5, exe: exe, ownerOK: true}}, []string{inst}, "", 1)
	if len(got) != 1 {
		t.Fatalf("selectAgents(%q) = %+v, want it matched to %s", exe, got, inst)
	}
}

func TestInstallPaths(t *testing.T) {
	paths := InstallPaths()
	switch runtime.GOOS {
	case "darwin":
		// The app bundle's binary first, then the bare one (#693).
		want := []string{"/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo", "/opt/sentinelgo/sentinelgo"}
		if !slices.Equal(paths, want) {
			t.Errorf("InstallPaths() = %v, want %v", paths, want)
		}
	case "linux":
		if len(paths) != 1 || paths[0] != "/opt/sentinelgo/sentinelgo" {
			t.Errorf("InstallPaths() = %v", paths)
		}
	case "windows":
		if len(paths) != 1 || !strings.EqualFold(filepath.Base(filepath.Dir(paths[0])), "SentinelGo") || filepath.Base(paths[0]) != "sentinelgo.exe" {
			t.Errorf("InstallPaths() = %v", paths)
		}
	}
}

// The kernel reports an executable with symlinks resolved, so an install path
// under a symlinked folder still has to match.
func TestSelectAgents_InstallPathThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs a privilege on Windows")
	}
	fakeVersion(t)
	target := t.TempDir()
	exe := filepath.Join(target, "sentinelgo")
	if err := os.WriteFile(exe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "opt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	inst := filepath.Join(link, "sentinelgo")
	got := selectAgents([]candidate{{pid: 5, exe: resolved, ownerOK: true}}, []string{inst}, "", 1)
	if len(got) != 1 {
		t.Fatalf("selectAgents(%q) with install path %q = %+v, want a match", resolved, inst, got)
	}
}
