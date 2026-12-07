//go:build linux

package enrollment

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testAdminFile points the admin source at a file in a temp dir that the
// test's user counts as root for, and returns its path.
func testAdminFile(t *testing.T) string {
	t.Helper()
	prevFile, prevUID := adminFile, adminUID
	t.Cleanup(func() { adminFile, adminUID = prevFile, prevUID })
	adminFile = filepath.Join(t.TempDir(), "enrollment.json")
	adminUID = uint32(os.Getuid()) // #nosec G115 -- a uid fits in uint32
	return adminFile
}

func writeAdmin(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // past the umask
		t.Fatal(err)
	}
}

// Linux reads the token from /etc/sentinelgo/enrollment.json (#627), one
// written after install included.
func TestPlatformSource_AdminFile(t *testing.T) {
	path := testAdminFile(t)
	if _, err := platformSource(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("no file: %v", err)
	}
	writeAdmin(t, path, `{"console_url":"https://console.example.com"}`, 0o600)
	if _, err := platformSource(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("file without a token: %v", err)
	}

	writeAdmin(t, path, `{"enrollment_token":" tok ","console_url":"https://console.example.com/"}`, 0o600)
	src, err := platformSource()
	if err != nil || src.Token != "tok" || src.ConsoleURL != "https://console.example.com" || src.Via != ViaAdminFile || src.file != "" {
		t.Fatalf("src %+v err %v", src, err)
	}

	writeAdmin(t, path, `{"enrollment_token":"tok","server_url":"https://api.example.com/","anon_key":"anon"}`, 0o600)
	src, err = platformSource()
	if err != nil || src.ServerURL != "https://api.example.com" || src.AnonKey != "anon" {
		t.Fatalf("src %+v err %v", src, err)
	}
}

// A file someone besides root can read or write, or one that isn't valid,
// is an error, not a silent wait.
func TestPlatformSource_AdminFileRefused(t *testing.T) {
	const ok = `{"enrollment_token":"tok","console_url":"https://console.example.com"}`
	for name, c := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"group readable": {ok, 0o640},
		"world readable": {ok, 0o604},
		"group writable": {ok, 0o620},
		"no server":      {`{"enrollment_token":"tok"}`, 0o600},
		"http console":   {`{"enrollment_token":"tok","console_url":"http://console.example.com"}`, 0o600},
		"unknown key":    {`{"enrollment_token":"tok","console_url":"https://console.example.com","tokn":"x"}`, 0o600},
		"enrolled_via":   {`{"enrollment_token":"tok","console_url":"https://console.example.com","enrolled_via":"tag"}`, 0o600},
		"not json":       {`tok`, 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			path := testAdminFile(t)
			writeAdmin(t, path, c.body, c.mode)
			if src, err := platformSource(); err == nil || errors.Is(err, ErrNoToken) {
				t.Errorf("accepted: %+v %v", src, err)
			}
		})
	}

	t.Run("other owner", func(t *testing.T) {
		path := testAdminFile(t)
		writeAdmin(t, path, ok, 0o600)
		adminUID++ // the file's owner is no longer "root"
		if _, err := platformSource(); err == nil || !strings.Contains(err.Error(), "owned by root") {
			t.Errorf("platformSource = %v, want the ownership error", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		path := testAdminFile(t)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := platformSource(); err == nil || errors.Is(err, ErrNoToken) {
			t.Errorf("a directory was accepted: %v", err)
		}
	})
}

// The admin file sits between properties and the installer's code, like
// the Windows policy key.
func TestFind_AdminFilePrecedence(t *testing.T) {
	writeAdmin(t, testAdminFile(t), `{"enrollment_token":"admin","console_url":"https://console.example.com"}`, 0o600)
	cfg := tempConfig(t)

	writeToken(t, cfg, map[string]string{"enrollment_token": "typed", "console_url": "https://other.example.com", "enrolled_via": ViaCodeEntry})
	if src, err := Find(cfg); err != nil || src.Token != "admin" || src.Via != ViaAdminFile {
		t.Errorf("admin file vs typed code: %+v %v", src, err)
	}
	writeToken(t, cfg, map[string]string{"enrollment_token": "props", "server_url": "https://api.example.com", "anon_key": "k"})
	if src, err := Find(cfg); err != nil || src.Token != "props" {
		t.Errorf("properties vs admin file: %+v %v", src, err)
	}
}

func TestTokenMayArriveLater_Linux(t *testing.T) {
	if !TokenMayArriveLater {
		t.Error("the admin file can arrive after install: the agent must wait for it")
	}
}
