package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinelgo/internal/agentuninstall"
)

const cliTestToken = "4K7QX-M2ZPA-91HVD-RT0EB-WJ6SN-C83FY"

func stubAgentUninstall(t *testing.T, runErr error) (*agentuninstall.RunOptions, *bool, string) {
	t.Helper()
	var got agentuninstall.RunOptions
	removed := false
	logPath := filepath.Join(t.TempDir(), "logs", "agent-uninstall.log")
	oldLog, oldRun, oldRemove := agentUninstallLogPathFn, runAgentUninstallFn, removeUninstallerSelfFn
	agentUninstallLogPathFn = func() string { return logPath }
	runAgentUninstallFn = func(o agentuninstall.RunOptions, cleanup func()) error {
		got = o
		if cleanup == nil {
			t.Error("no cleanup")
		}
		return runErr
	}
	removeUninstallerSelfFn = func() { removed = true }
	t.Cleanup(func() {
		agentUninstallLogPathFn, runAgentUninstallFn, removeUninstallerSelfFn = oldLog, oldRun, oldRemove
	})
	return &got, &removed, logPath
}

func abs(p string) string {
	a, _ := filepath.Abs(p)
	return a
}

func TestRunAgentUninstall(t *testing.T) {
	got, removed, logPath := stubAgentUninstall(t, nil)
	exe, cfg := abs("/opt/sentinelgo/sentinelgo"), abs("/opt/sentinelgo/.sentinelgo/config.json")
	args := []string{"-method", "msi", "-exe", exe, "-config", cfg,
		"-product-code", "{11111111-2222-3333-4444-555555555555}", "-token-stdin", "-delay", "0s"}
	var stderr bytes.Buffer
	if code := RunAgentUninstall(args, strings.NewReader(cliTestToken+"\n"), &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if got.Token != cliTestToken || got.Install.Method != agentuninstall.MethodMSI ||
		got.Install.ProductCode == "" || got.ExePath != exe || got.ConfigPath != cfg || got.Delay != 0 {
		t.Errorf("options %+v", got.Install)
	}
	if !*removed {
		t.Error("temp copy not removed")
	}
	if b, _ := os.ReadFile(logPath); bytes.Contains(b, []byte(cliTestToken)) {
		t.Error("token in the log")
	}
}

func TestRunAgentUninstall_DefaultsAndFailure(t *testing.T) {
	got, _, _ := stubAgentUninstall(t, errors.New("msiexec failed"))
	exe, cfg := abs("/opt/sentinelgo/sentinelgo"), abs("/opt/sentinelgo/.sentinelgo/config.json")
	code := RunAgentUninstall([]string{"-method", "systemd", "-exe", exe, "-config", cfg}, strings.NewReader(cliTestToken), &bytes.Buffer{})
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if got.Token != "" || got.Delay != agentuninstall.StartDelay {
		t.Errorf("token read without -token-stdin, or delay %s", got.Delay)
	}
}

func TestRunAgentUninstall_BadArgs(t *testing.T) {
	got, _, _ := stubAgentUninstall(t, nil)
	exe, cfg := abs("/opt/sentinelgo/sentinelgo"), abs("/opt/sentinelgo/.sentinelgo/config.json")
	for _, args := range [][]string{
		{"-method", "bogus", "-exe", exe, "-config", cfg},
		{"-method", "systemd", "-exe", "relative", "-config", cfg},
		{"-method", "systemd", "-exe", exe},
		{"-nope"},
	} {
		if code := RunAgentUninstall(args, strings.NewReader(""), &bytes.Buffer{}); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if got.Install.Method != "" {
		t.Error("ran with bad arguments")
	}
	if p := agentUninstallLogPath(); !filepath.IsAbs(p) && !strings.Contains(p, `\`) {
		t.Errorf("log path %q", p)
	}
}
