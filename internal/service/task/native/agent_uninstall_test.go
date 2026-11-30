package native

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sentinelgo/internal/agentuninstall"
	"sentinelgo/internal/config"
	"sentinelgo/internal/taskstore"
	"sentinelgo/internal/uninstallprotect"
)

const uninstallTestToken = "4K7QX-M2ZPA-91HVD-RT0EB-WJ6SN-C83FY"

// protectState writes an enabled protection state whose hash matches token.
func protectState(t *testing.T, cfgPath, token string) {
	t.Helper()
	salt := bytes.Repeat([]byte{7}, 16)
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(uninstallprotect.Normalize(token)))
	err := uninstallprotect.Save(uninstallprotect.StatePath(cfgPath), uninstallprotect.State{
		Enabled: true, Version: 1, Salt: hex.EncodeToString(salt), TokenHash: hex.EncodeToString(h.Sum(nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
}

type uninstallHarness struct {
	calls   []string
	spawned *agentuninstall.SpawnOptions
	logs    bytes.Buffer
	cfg     *config.Config
}

func newUninstallHarness(t *testing.T, inst agentuninstall.Install, grant func() (string, error)) *uninstallHarness {
	t.Helper()
	u := &uninstallHarness{cfg: &config.Config{Path: filepath.Join(t.TempDir(), "config.json")}}
	oldDetect, oldSpawn, oldExe, oldRoot := detectInstallFn, spawnUninstallerFn, agentExecutableFn, isRootFn
	detectInstallFn = func() (agentuninstall.Install, error) { u.calls = append(u.calls, "detect"); return inst, nil }
	spawnUninstallerFn = func(o agentuninstall.SpawnOptions) error {
		u.calls = append(u.calls, "spawn")
		u.spawned = &o
		return nil
	}
	agentExecutableFn = func() (string, error) { return "/opt/sentinelgo/sentinelgo", nil }
	isRootFn = func() bool { return true }
	SetAgentUninstall(&AgentUninstallHooks{
		Grant: func(_ context.Context, taskID string) (string, error) {
			u.calls = append(u.calls, "grant:"+taskID)
			return grant()
		},
		SyncProtection: func(context.Context) error { u.calls = append(u.calls, "sync"); return nil },
		Report: func(_ context.Context, r agentuninstall.Report) error {
			u.calls = append(u.calls, "report:"+r.Reason+":"+string(r.Method))
			return nil
		},
	})
	prevLog := log.Writer()
	log.SetOutput(&u.logs)
	t.Cleanup(func() {
		detectInstallFn, spawnUninstallerFn, agentExecutableFn, isRootFn = oldDetect, oldSpawn, oldExe, oldRoot
		SetAgentUninstall(nil)
		log.SetOutput(prevLog)
		h := Find(AgentUninstallSlug).(*agentUninstallHandler)
		h.mu.Lock()
		h.methods = nil
		h.mu.Unlock()
	})
	return u
}

func (u *uninstallHarness) assertNoToken(t *testing.T, note string, err error) {
	t.Helper()
	for what, s := range map[string]string{"note": note, "log": u.logs.String()} {
		if strings.Contains(s, uninstallTestToken) {
			t.Errorf("token in the %s: %q", what, s)
		}
	}
	if err != nil && strings.Contains(err.Error(), uninstallTestToken) {
		t.Errorf("token in the error: %v", err)
	}
}

var msiInstall = agentuninstall.Install{Method: agentuninstall.MethodMSI, ProductCode: "{11111111-2222-3333-4444-555555555555}"}

func TestAgentUninstall_Order(t *testing.T) {
	u := newUninstallHarness(t, msiInstall, func() (string, error) { return uninstallTestToken, nil })
	protectState(t, u.cfg.Path, uninstallTestToken)
	h := Find(AgentUninstallSlug)
	if h == nil {
		t.Fatal("agent-uninstall not registered")
	}
	task := taskstore.Task{ID: "task-1", Slug: AgentUninstallSlug}
	note, err := h.Run(context.Background(), u.cfg, task)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"detect", "grant:task-1", "spawn"}; !slices.Equal(u.calls, want) {
		t.Errorf("calls %v, want %v", u.calls, want)
	}
	if !strings.HasSuffix(note, `{"uninstalling":true,"method":"msi"}`) {
		t.Errorf("note %q", note)
	}
	if u.spawned.Token != uninstallTestToken || u.spawned.ConfigPath != u.cfg.Path || u.spawned.Delay != agentuninstall.StartDelay {
		t.Errorf("spawn options %+v", u.spawned.Install)
	}
	u.assertNoToken(t, note, nil)

	// The executor calls AfterReport once the success is reported.
	h.(AfterReporter).AfterReport(context.Background(), u.cfg, task)
	if u.calls[len(u.calls)-1] != "report:console:msi" {
		t.Errorf("calls %v", u.calls)
	}
	// Only once per task.
	n := len(u.calls)
	h.(AfterReporter).AfterReport(context.Background(), u.cfg, task)
	if len(u.calls) != n {
		t.Error("agent_report_uninstall sent twice")
	}
}

func TestAgentUninstall_TokenOnlyForMSI(t *testing.T) {
	u := newUninstallHarness(t, agentuninstall.Install{Method: agentuninstall.MethodSystemd},
		func() (string, error) { return uninstallTestToken, nil })
	if _, err := Find(AgentUninstallSlug).Run(context.Background(), u.cfg, taskstore.Task{ID: "t"}); err != nil {
		t.Fatal(err)
	}
	if u.spawned.Token != "" {
		t.Error("the token was handed to an uninstaller that doesn't use it")
	}
}

func TestAgentUninstall_RefusedGrantRemovesNothing(t *testing.T) {
	u := newUninstallHarness(t, msiInstall, func() (string, error) {
		return "", &agentuninstall.GrantRefusedError{Code: "55000", Message: "task is not running"}
	})
	h := Find(AgentUninstallSlug)
	_, err := h.Run(context.Background(), u.cfg, taskstore.Task{ID: "t"})
	if err == nil || !strings.Contains(err.Error(), "uninstall grant refused: task is not running") {
		t.Fatalf("err %v", err)
	}
	if slices.Contains(u.calls, "spawn") {
		t.Error("uninstaller started after a refused grant")
	}
	h.(AfterReporter).AfterReport(context.Background(), u.cfg, taskstore.Task{ID: "t"})
	if slices.ContainsFunc(u.calls, func(c string) bool { return strings.HasPrefix(c, "report") }) {
		t.Error("reported an uninstall that didn't start")
	}
}

func TestAgentUninstall_WrongTokenRemovesNothing(t *testing.T) {
	u := newUninstallHarness(t, msiInstall, func() (string, error) { return uninstallTestToken, nil })
	protectState(t, u.cfg.Path, "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ")
	note, err := Find(AgentUninstallSlug).Run(context.Background(), u.cfg, taskstore.Task{ID: "t"})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err %v", err)
	}
	if want := []string{"detect", "grant:t", "sync"}; !slices.Equal(u.calls, want) {
		t.Errorf("calls %v, want %v (re-sync once, never spawn)", u.calls, want)
	}
	u.assertNoToken(t, note, err)
}

func TestAgentUninstall_ResyncFixesRotatedToken(t *testing.T) {
	u := newUninstallHarness(t, msiInstall, func() (string, error) { return uninstallTestToken, nil })
	protectState(t, u.cfg.Path, "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ")
	agentUninstallHooks.SyncProtection = func(context.Context) error {
		u.calls = append(u.calls, "sync")
		protectState(t, u.cfg.Path, uninstallTestToken)
		return nil
	}
	if _, err := Find(AgentUninstallSlug).Run(context.Background(), u.cfg, taskstore.Task{ID: "t"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"detect", "grant:t", "sync", "spawn"}; !slices.Equal(u.calls, want) {
		t.Errorf("calls %v, want %v", u.calls, want)
	}
}

func TestAgentUninstall_ProtectionOffNoToken(t *testing.T) {
	u := newUninstallHarness(t, msiInstall, func() (string, error) { return "", nil })
	if _, err := Find(AgentUninstallSlug).Run(context.Background(), u.cfg, taskstore.Task{ID: "t"}); err != nil {
		t.Fatal(err)
	}
	if u.spawned == nil || u.spawned.Token != "" {
		t.Errorf("spawned %+v", u.spawned)
	}
}

func TestAgentUninstall_FailuresBeforeSpawn(t *testing.T) {
	u := newUninstallHarness(t, msiInstall, func() (string, error) { return "", nil })
	h := Find(AgentUninstallSlug)

	detectInstallFn = func() (agentuninstall.Install, error) {
		return agentuninstall.Install{}, errors.New("can't tell how the agent was installed")
	}
	if _, err := h.Run(context.Background(), u.cfg, taskstore.Task{ID: "t"}); err == nil {
		t.Error("undetected install not an error")
	}
	detectInstallFn = func() (agentuninstall.Install, error) { return msiInstall, nil }
	spawnUninstallerFn = func(agentuninstall.SpawnOptions) error { return errors.New("boom") }
	if _, err := h.Run(context.Background(), u.cfg, taskstore.Task{ID: "t"}); err == nil || !strings.Contains(err.Error(), "could not start the uninstaller") {
		t.Errorf("spawn failure: %v", err)
	}
	h.(AfterReporter).AfterReport(context.Background(), u.cfg, taskstore.Task{ID: "t"})
	if slices.ContainsFunc(u.calls, func(c string) bool { return strings.HasPrefix(c, "report") }) {
		t.Error("reported after a failed spawn")
	}

	SetAgentUninstall(nil)
	if _, err := h.Run(context.Background(), u.cfg, taskstore.Task{ID: "t"}); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("without hooks: %v", err)
	}
}
