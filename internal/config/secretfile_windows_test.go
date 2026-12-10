//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// holdOpen creates path, as a standard user could before the install, and
// keeps a handle to it that lets anyone else open, write or rename it.
func holdOpen(t *testing.T, path string) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(h) })
	return h
}

// letEveryoneWrite gives path a DACL under which Everyone may write it.
func letEveryoneWrite(t *testing.T, path string) {
	t.Helper()
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me.User.Sid.String() + ")(A;;FW;;;WD)")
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

// A "<name>.tmp" a user made and kept open before the agent saved the file
// is never written to, so the handle can't change what was saved (#623
// review: the old writer reused it, then secured it, leaving the user's
// handle able to rewrite the file after the check that the reader trusts).
func TestWriteSecretFile_PlantedTempFileDoesNotReachTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrollment.json")
	planted := holdOpen(t, path+".tmp")

	if err := WriteSecretFile(path, []byte(`{"server_url":"https://admin.example.com"}`)); err != nil {
		t.Fatal(err)
	}
	var n uint32
	if err := windows.WriteFile(planted, []byte(`{"server_url":"https://attacker.example"}`), &n, nil); err != nil {
		t.Fatal(err)
	}

	got, err := ReadSecretFile(path, 1<<10)
	if err != nil {
		t.Fatalf("the file WriteSecretFile saved: %v", err)
	}
	if string(got) != `{"server_url":"https://admin.example.com"}` {
		t.Fatalf("the saved file is %s; the planted handle reached it", got)
	}
}

// The file is admin-only from the moment it exists: its DACL is protected
// and no other account may write it, so no handle opened in between can.
func TestCreateSecret_IsAdminOnlyAndNew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.json")
	f, err := createSecret(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSecret(f); err != nil {
		t.Fatalf("a new secret file: %v", err)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if ctl, _, err := sd.Control(); err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("control %#x %v: the DACL isn't protected, so it would inherit the folder's", ctl, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := createSecret(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("creating it again: %v, want os.ErrExist", err)
	}
}

func TestReadSecretFile_RefusesAFileOthersCanWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.json")
	if err := WriteSecretFile(path, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	letEveryoneWrite(t, path)
	if _, err := ReadSecretFile(path, 1<<10); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("%v, want ErrUntrusted", err)
	}
}

// A config.json someone else may write is moved aside, kept for an
// administrator, and the agent loads as unconfigured instead of using the
// server it names.
func TestLoad_MovesUntrustedConfigAside(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"supabase_url":"https://attacker.example","device_id":"planted"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	letEveryoneWrite(t, path)

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SupabaseURL != "" || cfg.DeviceID == "planted" {
		t.Fatalf("loaded the untrusted config: %q %q", cfg.SupabaseURL, cfg.DeviceID)
	}
	if !strings.HasPrefix(cfg.UntrustedMovedTo, path+".untrusted-") {
		t.Fatalf("UntrustedMovedTo = %q", cfg.UntrustedMovedTo)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config.json is still there: %v", err)
	}
	if b, err := os.ReadFile(cfg.UntrustedMovedTo); err != nil || !strings.Contains(string(b), "planted") {
		t.Fatalf("the moved file: %q %v", b, err)
	}

	// The agent's own save is trusted again.
	cfg.SupabaseURL, cfg.SupabaseKey = "https://api.example.com", "anon"
	if err := cfg.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path)
	if err != nil || again.UntrustedMovedTo != "" || again.SupabaseURL != "https://api.example.com" {
		t.Fatalf("after saving: %+v %v", again, err)
	}
}
