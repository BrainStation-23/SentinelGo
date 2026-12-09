package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinelgo/internal/config"
	"sentinelgo/internal/enrollment"
)

// A token file next to an install script (#639) is saved like -token: an
// admin's token, sealed, never printed.
func TestRunEnroll_FromFile(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		want       map[string]string
	}{
		{"api", `{"enrollment_token":"file-tok","server_url":"https://api.example.com/","anon_key":"anon"}`,
			map[string]string{"server_url": "https://api.example.com", "anon_key": "anon"}},
		{"console", `{"enrollment_token":"file-tok","console_url":"https://console.example.com"}`,
			map[string]string{"console_url": "https://console.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFromFile(t, tc.file, tc.want) })
	}
}

// checkFromFile runs -from-file on file and checks the saved token file
// holds want.
func checkFromFile(t *testing.T, file string, want map[string]string) {
	t.Helper()
	dir := t.TempDir()
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
	src := filepath.Join(t.TempDir(), "enrollment.json")
	if err := os.WriteFile(src, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := RunEnroll([]string{"-from-file", src}, nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), "file-tok") {
		t.Error("the token was printed")
	}
	b, err := readTokenFile(filepath.Join(dir, enrollment.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want["enrollment_token"], want["enrolled_via"] = "file-tok", enrollment.ViaProperties
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	// The file is only read: the install script deletes it.
	if _, err := os.Stat(src); err != nil {
		t.Errorf("the source file is gone: %v", err)
	}
}

func TestRunEnroll_FromFileRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		args       []string
		exit       int
	}{
		{"enrolled_via", `{"enrollment_token":"t","console_url":"https://console.example.com","enrolled_via":"tag"}`, nil, 1},
		{"unknown field", `{"enrollment_token":"t","console_url":"https://console.example.com","sever_url":"x"}`, nil, 1},
		{"no token", `{"console_url":"https://console.example.com"}`, nil, 1},
		{"http console", `{"enrollment_token":"t","console_url":"http://console.example.com"}`, nil, 1},
		{"two values", `{"enrollment_token":"t","console_url":"https://console.example.com"}{}`, nil, 1},
		{"with -token", `{"enrollment_token":"t","console_url":"https://console.example.com"}`, []string{"-token", "x"}, 2},
		{"with -console", `{"enrollment_token":"t","console_url":"https://console.example.com"}`, []string{"-console", "https://c.example.com"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
			src := filepath.Join(t.TempDir(), "enrollment.json")
			if err := os.WriteFile(src, []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			if code := RunEnroll(append([]string{"-from-file", src}, tc.args...), nil, &out, &errOut); code != tc.exit {
				t.Errorf("exit %d, want %d (%s)", code, tc.exit, errOut.String())
			}
			if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
				t.Error("a token file was written")
			}
		})
	}
	// A directory or a missing file isn't read.
	dir := t.TempDir()
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
	for _, p := range []string{t.TempDir(), filepath.Join(dir, "missing.json")} {
		var out, errOut bytes.Buffer
		if code := RunEnroll([]string{"-from-file", p}, nil, &out, &errOut); code != 1 {
			t.Errorf("%s: exit %d, want 1", p, code)
		}
	}
}

// An agent that is already configured doesn't need the token: nothing is
// saved, and the exit code is 0 so the script goes on (and deletes it).
func TestRunEnroll_FromFileConfigured(t *testing.T) {
	dir := t.TempDir()
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json"), SupabaseURL: "https://api.example.com"})
	src := filepath.Join(t.TempDir(), "enrollment.json")
	if err := os.WriteFile(src, []byte(`{"enrollment_token":"t","console_url":"https://console.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := RunEnroll([]string{"-from-file", src}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already configured") {
		t.Errorf("exit %d, %q %q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
		t.Error("a token file was written")
	}
}

// On a configured agent a stale or malformed token file doesn't fail the
// install (#623 review): the scripts run this after stopping the service.
func TestRunEnroll_FromFileConfiguredIgnoresABadFile(t *testing.T) {
	dir := t.TempDir()
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json"), SupabaseURL: "https://api.example.com"})
	for name, body := range map[string]string{
		"unknown field": `{"enrollment_token":"t","console_url":"https://console.example.com","extra":1}`,
		"BOM":           string([]byte{0xEF, 0xBB, 0xBF}) + `{"enrollment_token":"t","console_url":"https://console.example.com"}`,
		"no token":      `{"console_url":"https://console.example.com"}`,
	} {
		src := filepath.Join(t.TempDir(), "enrollment.json")
		if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if code := RunEnroll([]string{"-from-file", src}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already configured") {
			t.Errorf("%s: exit %d, %q %q", name, code, out.String(), errOut.String())
		}
	}
}
