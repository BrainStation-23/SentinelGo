//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// useDirs points the default and old Windows data folders at temp folders.
func useDirs(t *testing.T) (newDir, legacy string) {
	t.Helper()
	root := t.TempDir()
	newDir = filepath.Join(root, "Program Files", "SentinelGo", ".sentinelgo")
	legacy = filepath.Join(root, "SentinelGo", ".sentinelgo")
	savedPath, savedLegacy := WindowsConfigPath, LegacyWindowsDir
	WindowsConfigPath, LegacyWindowsDir = filepath.Join(newDir, "config.json"), legacy
	t.Cleanup(func() { WindowsConfigPath, LegacyWindowsDir = savedPath, savedLegacy })
	return newDir, legacy
}

// An agent whose service still passes the old -config path uses the new
// folder: it imports the old config.json, copies the other files an
// administrator or the agent wrote (not a user's, not a running update's),
// and removes the old folder once healthy and no update is pending.
func TestLegacyFolderMigration(t *testing.T) {
	newDir, legacy := useDirs(t)
	writeImport(t, filepath.Join(legacy, "config.json"), importBody)
	for _, f := range []string{"tasks.sqlite", "update_rollback.json", "update_marker.json", "sentinelgo.lock", filepath.Join("dlp-quarantine", "q1")} {
		writeImport(t, filepath.Join(legacy, f), "data "+f)
	}
	planted := filepath.Join(legacy, "dlp_policy.json")
	writeImport(t, planted, "planted")
	letEveryoneWrite(t, planted)

	cfg, err := Load(filepath.Join(legacy, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(cfg.Path, filepath.Join(newDir, "config.json")) {
		t.Fatalf("path %q, want the new folder", cfg.Path)
	}
	if cfg.AgentSecret != "s3cret-agent" || cfg.LegacyDir() != legacy {
		t.Fatalf("imported %q, legacy %q", cfg.AgentSecret, cfg.LegacyDir())
	}
	for f, want := range map[string]bool{
		"tasks.sqlite": true, "update_rollback.json": true, filepath.Join("dlp-quarantine", "q1"): true,
		"update_marker.json": false, "sentinelgo.lock": false, "dlp_policy.json": false, "config.json": false,
	} {
		_, err := os.Stat(filepath.Join(newDir, f))
		if got := err == nil; got != want {
			t.Errorf("%s copied: %v, want %v", f, got, want)
		}
	}
	if b, err := ReadSecretFile(filepath.Join(newDir, "tasks.sqlite"), 1<<10); err != nil || string(b) != "data tasks.sqlite" {
		t.Errorf("the copy: %q %v", b, err)
	}

	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	// A self-update waits for its confirmation there: the folder stays.
	if err := cfg.RetireImports(func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); err != nil || cfg.LegacyDir() == "" {
		t.Fatalf("removed while an update was pending: %v", err)
	}
	// So is its config.json: a rollback restores a binary that reads it.
	if _, err := os.Stat(filepath.Join(legacy, "config.json")); err != nil {
		t.Fatalf("the old config.json was deleted while an update was pending: %v", err)
	}
	if err := cfg.RetireImports(func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(legacy)); !os.IsNotExist(err) || cfg.LegacyDir() != "" {
		t.Fatalf("the old folder is still there: %v %q", err, cfg.LegacyDir())
	}

	again, err := Load(WindowsConfigPath)
	if err != nil || again.AgentSecret != "s3cret-agent" || again.LegacyDir() != "" || !again.LegacyRetired {
		t.Fatalf("after migrating: %q %q %v %v", again.AgentSecret, again.LegacyDir(), again.LegacyRetired, err)
	}

	// The retirement is recorded: a folder made there later, even one
	// that looks like an older install's, is never read.
	writeImport(t, filepath.Join(legacy, "config.json"), strings.Replace(importBody, "s3cret-agent", "attacker", 1))
	later, err := Load(WindowsConfigPath)
	if err != nil || later.LegacyDir() != "" || later.AgentSecret != "s3cret-agent" {
		t.Fatalf("a folder made after the migration was used: %q %q %v", later.LegacyDir(), later.AgentSecret, err)
	}
}

// A C:\SentinelGo a standard user made, or whose access list lets others
// write it, isn't an older install's: nothing in it is imported or used,
// since the updater runs what its marker names as SYSTEM (#623 review).
func TestLegacyFolder_UntrustedIsIgnored(t *testing.T) {
	for _, which := range []string{"root", "data"} {
		t.Run(which, func(t *testing.T) {
			newDir, legacy := useDirs(t)
			writeImport(t, filepath.Join(legacy, "config.json"), importBody)
			writeImport(t, filepath.Join(legacy, "update_marker.json"), "{}")
			target := legacy
			if which == "root" {
				target = filepath.Dir(legacy)
			}
			letEveryoneWriteDir(t, target)

			cfg, err := Load(filepath.Join(legacy, "config.json"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.LegacyDir() != "" || cfg.AgentSecret != "" {
				t.Fatalf("used the folder: legacy %q, secret %q", cfg.LegacyDir(), cfg.AgentSecret)
			}
			if cfg.LegacyRetired {
				t.Error("marked retired: an administrator who fixes the folder couldn't migrate it")
			}
			if _, err := os.Stat(filepath.Join(newDir, "update_marker.json")); !os.IsNotExist(err) {
				t.Errorf("copied a file from it: %v", err)
			}
		})
	}
}

// A junction at C:\SentinelGo (to the live data folder, say) isn't the
// old folder either: RetireImports would delete what it leads to.
func TestLegacyFolder_JunctionIsIgnored(t *testing.T) {
	newDir, legacy := useDirs(t)
	real := filepath.Join(t.TempDir(), "elsewhere")
	writeImport(t, filepath.Join(real, ".sentinelgo", "config.json"), importBody)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Dir(legacy), real).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(filepath.Dir(legacy)) })

	cfg, err := Load(WindowsConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LegacyDir() != "" || cfg.AgentSecret != "" {
		t.Fatalf("used the junction: legacy %q, secret %q", cfg.LegacyDir(), cfg.AgentSecret)
	}
	if _, err := os.Stat(filepath.Join(newDir, "config.json")); !os.IsNotExist(err) {
		t.Errorf("copied from the junction: %v", err)
	}
}

// With no old folder the migration is done: one made later is ignored.
func TestLegacyFolder_NoneMeansDone(t *testing.T) {
	_, legacy := useDirs(t)
	writeImport(t, WindowsConfigPath, importBody)
	cfg, err := Load(WindowsConfigPath)
	if err != nil || !cfg.LegacyRetired {
		t.Fatalf("retired %v, %v", cfg.LegacyRetired, err)
	}
	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	writeImport(t, filepath.Join(legacy, "update_marker.json"), "{}")
	again, err := Load(WindowsConfigPath)
	if err != nil || again.LegacyDir() != "" {
		t.Fatalf("a folder made after install was used: %q %v", again.LegacyDir(), err)
	}
}

// letEveryoneWriteDir gives the folder path a DACL under which Everyone may
// add files to it; what is in it keeps the access it inherited.
func letEveryoneWriteDir(t *testing.T, path string) {
	t.Helper()
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me.User.Sid.String() + ")(A;;FW;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// install.bat puts a console download's config.json in the new folder
// only; it wins over an older install's, whose secret it replaced.
func TestLegacyFolder_NewImportWins(t *testing.T) {
	_, legacy := useDirs(t)
	writeImport(t, filepath.Join(legacy, "config.json"), strings.Replace(importBody, "s3cret-agent", "old-secret", 1))
	writeImport(t, WindowsConfigPath, importBody)
	cfg, err := Load(filepath.Join(legacy, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentSecret != "s3cret-agent" || cfg.LegacyDir() != legacy {
		t.Fatalf("secret %q, legacy %q; want the new folder's import", cfg.AgentSecret, cfg.LegacyDir())
	}
}
