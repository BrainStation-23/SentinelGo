package agentuninstall

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func stubStart(t *testing.T, err error) *struct {
	bin  string
	args []string
} {
	t.Helper()
	got := &struct {
		bin  string
		args []string
	}{}
	old := startDetachedFn
	startDetachedFn = func(bin string, args []string, _ SpawnOptions) error {
		got.bin, got.args = bin, args
		return err
	}
	t.Cleanup(func() { startDetachedFn = old })
	return got
}

func TestSpawn_CopiesAndStarts(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	got := stubStart(t, nil)
	o := SpawnOptions{
		Install: Install{Method: MethodMSI, ProductCode: "{11111111-2222-3333-4444-555555555555}"},
		Token:   testToken, ExePath: "/opt/sentinelgo/sentinelgo", ConfigPath: "/opt/sentinelgo/.sentinelgo/config.json",
		Delay: StartDelay,
	}
	if err := Spawn(o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(got.bin)) })
	if !isTempCopy(got.bin) {
		t.Errorf("not started from a temp copy: %s", got.bin)
	}
	self, _ := os.Executable()
	a, _ := os.ReadFile(self)
	b, err := os.ReadFile(got.bin)
	if err != nil || len(a) != len(b) {
		t.Errorf("copy differs: %v", err)
	}
	if !slices.Equal(got.args, RunArgs(o)) {
		t.Errorf("args %v", got.args)
	}
}

func TestSpawn_Failures(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	got := stubStart(t, errors.New("no systemd-run"))
	if err := Spawn(SpawnOptions{Install: Install{Method: "bogus"}}); err == nil || got.bin != "" {
		t.Error("unknown method spawned")
	}
	if err := Spawn(SpawnOptions{Install: Install{Method: MethodSystemd}}); err == nil {
		t.Fatal("start failure not reported")
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("temp copy left behind: %v", entries)
	}
}

func TestTokenPipe(t *testing.T) {
	r, err := tokenPipe(testToken)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(r)
	if err != nil || string(b) != testToken {
		t.Errorf("read %q, %v", b, err)
	}
}

func TestCopyFile_Errors(t *testing.T) {
	dir := t.TempDir()
	if err := copyFile(filepath.Join(dir, "missing"), filepath.Join(dir, "out")); err == nil {
		t.Error("missing source copied")
	}
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src, src); err == nil {
		t.Error("overwrote an existing file")
	}
}

func TestDefaultRunner(t *testing.T) {
	var logged []string
	cleaned := false
	r := DefaultRunner(func() { cleaned = true }, func(f string, _ ...any) { logged = append(logged, f) })
	dir := t.TempDir()
	f := filepath.Join(dir, "x")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveFile(f); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveFile(f); err != nil {
		t.Errorf("a missing file is not an error: %v", err)
	}
	if _, err := r.Exec([]string{filepath.Join(dir, "no-such-tool")}); err == nil {
		t.Error("a missing tool ran")
	}
	r.Cleanup()
	r.Logf("x")
	if !cleaned || len(logged) != 1 {
		t.Error("cleanup or log not wired")
	}
	if !isWindows() {
		if r.StopService() == nil || r.DeleteService() == nil {
			t.Error("Windows service steps succeeded off Windows")
		}
	}
}

func TestRun_UsesTheEnvironment(t *testing.T) {
	rec := &recorder{}
	r := rec.runner()
	err := Run(RunOptions{
		Install: Install{Method: MethodSystemd},
		ExePath: "/opt/sentinelgo/sentinelgo", ConfigPath: "/opt/sentinelgo/.sentinelgo/config.json",
	}, r)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rec.log, "cleanup") || slices.Contains(rec.log, "sleep") {
		t.Errorf("log %v", rec.log)
	}
	if err := Run(RunOptions{Install: Install{Method: "bogus"}}, r); err == nil {
		t.Error("unknown method ran")
	}
}

func TestRunStep_Kinds(t *testing.T) {
	stopped, deleted := false, false
	r := (&recorder{}).runner()
	r.StopService = func() error { stopped = true; return nil }
	r.DeleteService = func() error { deleted = true; return errors.New("in use") }
	r.Cleanup = nil
	if err := runStep(Step{Kind: StepStopService}, "", r); err != nil || !stopped {
		t.Error("stop")
	}
	if err := runStep(Step{Kind: StepDeleteService}, "", r); err == nil || !deleted {
		t.Error("delete")
	}
	if err := runStep(Step{Kind: StepCleanup}, "", r); err != nil {
		t.Error("cleanup without a func")
	}
	if err := runStep(Step{Kind: StepKind(99)}, "", r); err == nil {
		t.Error("unknown kind")
	}
	if s := (Step{Kind: StepKind(99)}).String(); !strings.Contains(s, "unknown") {
		t.Error(s)
	}
	if mask("abc", "") != "abc" || mask("a-"+testToken, testToken) != "a-***" {
		t.Error("mask")
	}
	RemoveSelf() // the test binary is not a temp copy: a no-op
	if (Method("bogus")).Valid() || !MethodLaunchd.Valid() {
		t.Error("Valid")
	}
}

func isWindows() bool { return filepath.Separator == '\\' }
