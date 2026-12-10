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
	"sentinelgo/internal/seal"
)

// readTokenFile returns the decrypted content of a token file, which the
// command writes sealed (#636).
func readTokenFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- a test's temp file
	if err != nil {
		return nil, err
	}
	return seal.Open(b)
}

// enrollConfig runs the command against cfg.
func enrollConfig(t *testing.T, cfg *config.Config) {
	t.Helper()
	prev := loadDefaultConfig
	loadDefaultConfig = func() (*config.Config, error) { return cfg, nil }
	t.Cleanup(func() { loadDefaultConfig = prev })
}

// The token from stdin lands in enrollment.json, where first-boot
// enrollment finds it (#358).
func TestRunEnroll_WritesTokenFile(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Path: filepath.Join(dir, "config.json")}
	enrollConfig(t, cfg)

	var out, errOut bytes.Buffer
	code := RunEnroll([]string{"-token", "-", "-server-url", "https://api.example.com/", "-anon-key", "anon"}, strings.NewReader("tok-123\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	b, err := readTokenFile(filepath.Join(dir, enrollment.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]string
	if err := json.Unmarshal(b, &f); err != nil || f["enrollment_token"] != "tok-123" || f["server_url"] != "https://api.example.com" || f["anon_key"] != "anon" {
		t.Errorf("token file %s (%v)", b, err)
	}
	if strings.Contains(out.String(), "tok-123") {
		t.Error("the token was printed")
	}
	src, err := enrollment.Find(cfg)
	if err != nil || src.Token != "tok-123" {
		t.Errorf("first-boot enrollment doesn't find it: %+v %v", src, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, enrollment.FileName+".tmp")); err == nil {
		t.Errorf("temp file left behind: %v", fi.Name())
	}
}

// A Linux package passes the token with the console's address instead of
// the API URL and key (#627). It is saved as an admin's token, which a
// typed code or an installer's tag never replaces.
func TestRunEnroll_TokenWithConsole(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Path: filepath.Join(dir, "config.json")}
	enrollConfig(t, cfg)

	var out, errOut bytes.Buffer
	code := RunEnroll([]string{"-token", "-", "-console", "https://console.example.com/"}, strings.NewReader("tok-9\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	src, err := enrollment.Find(cfg)
	if err != nil || src.Token != "tok-9" || src.ConsoleURL != "https://console.example.com" || src.ServerURL != "" || src.Via != enrollment.ViaProperties {
		t.Errorf("Find = %+v %v", src, err)
	}
	if code := RunEnroll([]string{"-code", "https://other.example.com#c"}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already saved") {
		t.Errorf("a typed code over the package's token: exit %d %q", code, out.String())
	}

	for name, args := range map[string][]string{
		"console and server":    {"-token", "t", "-console", "https://console.example.com", "-server-url", "https://api.example.com", "-anon-key", "a"},
		"console and half":      {"-token", "t", "-console", "https://console.example.com", "-anon-key", "a"},
		"server without key":    {"-token", "t", "-server-url", "https://api.example.com"},
		"installer and console": {"-from-installer", "x.pkg", "-console", "https://console.example.com"},
	} {
		if code := RunEnroll(args, nil, &out, &errOut); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	errOut.Reset()
	if code := RunEnroll([]string{"-token", "t", "-console", "http://console.example.com"}, nil, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "https") {
		t.Errorf("http console: exit %d %q", code, errOut.String())
	}
}

func TestRunEnroll_Refusals(t *testing.T) {
	dir := t.TempDir()
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
	var out, errOut bytes.Buffer
	if code := RunEnroll([]string{"-token", "t", "-server-url", "http://api.example.com", "-anon-key", "a"}, nil, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "https") {
		t.Errorf("http URL: exit %d %q", code, errOut.String())
	}
	if code := RunEnroll([]string{"-token", "t"}, nil, &out, &errOut); code != 2 {
		t.Errorf("missing flags: exit %d", code)
	}

	// An agent that's already configured doesn't take a token.
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json"), SupabaseURL: "https://api.example.com"})
	out.Reset()
	if code := RunEnroll([]string{"-token", "t", "-server-url", "https://api.example.com", "-anon-key", "a"}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already configured") {
		t.Errorf("configured agent: exit %d %q", code, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
		t.Error("a token file was written for a configured agent")
	}
}

// -from-installer saves the code in the package's file name, with the
// console it names (#612).
func TestRunEnroll_FromInstaller(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Path: filepath.Join(dir, "config.json")}
	enrollConfig(t, cfg)
	pkg := filepath.Join(dir, "SentinelGo-console.example.com_code-1 (1).pkg")
	if err := os.WriteFile(pkg, []byte("xar!"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := RunEnroll([]string{"-from-installer", pkg}, nil, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	b, err := readTokenFile(filepath.Join(dir, enrollment.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]string
	if err := json.Unmarshal(b, &f); err != nil || f["enrollment_token"] != "code-1" || f["console_url"] != "https://console.example.com" || f["enrolled_via"] != enrollment.ViaFileName {
		t.Errorf("token file %s (%v)", b, err)
	}
	if !strings.Contains(out.String(), "https://console.example.com") {
		t.Errorf("the console isn't shown: %s", out.String())
	}
	if strings.Contains(out.String(), "code-1") {
		t.Error("the code was printed")
	}
}

// A package without a code, or an already configured agent, saves nothing
// and doesn't fail the install. A tag never moves an enrolled agent.
func TestRunEnroll_FromInstallerNothingToDo(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "SentinelGo-console.example.com_code-1.pkg")
	if err := os.WriteFile(pkg, []byte("xar!"), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json"), SupabaseURL: "https://enrolled.example.com"})
	var out, errOut bytes.Buffer
	if code := RunEnroll([]string{"-from-installer", pkg}, nil, &out, &errOut); code != 0 {
		t.Errorf("configured: exit %d: %s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
		t.Error("a configured agent got a token file")
	}

	plain := filepath.Join(dir, "sentinelgo-darwin-universal.pkg")
	if err := os.WriteFile(plain, []byte("xar!"), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
	if code := RunEnroll([]string{"-from-installer", plain}, nil, &out, &errOut); code != 0 {
		t.Errorf("no code: exit %d: %s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
		t.Error("a package without a code wrote a token file")
	}

	if code := RunEnroll([]string{"-from-installer", plain, "-token", "t"}, nil, &out, &errOut); code != 2 {
		t.Errorf("-from-installer with -token: exit %d, want 2", code)
	}
}

// -code saves a code typed into the MSI's dialog (#613), pasted with its
// console or bare with -console, and never prints it.
func TestRunEnroll_Code(t *testing.T) {
	for _, args := range [][]string{
		{"-code", "https://console.example.com#typed-1"},
		{"-code", "typed-1", "-console", "console.example.com"},
		{"-code", "-", "-console", "https://console.example.com"},
	} {
		dir := t.TempDir()
		enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
		var out, errOut bytes.Buffer
		if code := RunEnroll(args, strings.NewReader("typed-1\n"), &out, &errOut); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, errOut.String())
		}
		b, err := readTokenFile(filepath.Join(dir, enrollment.FileName))
		if err != nil {
			t.Fatal(err)
		}
		var f map[string]string
		if err := json.Unmarshal(b, &f); err != nil || f["enrollment_token"] != "typed-1" || f["console_url"] != "https://console.example.com" || f["enrolled_via"] != enrollment.ViaCodeEntry {
			t.Errorf("%v: token file %s (%v)", args, b, err)
		}
		if strings.Contains(out.String()+errOut.String(), "typed-1") {
			t.Errorf("%v: the code was printed", args)
		}
	}
}

func TestRunEnroll_CodeRefusals(t *testing.T) {
	dir := t.TempDir()
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json")})
	var out, errOut bytes.Buffer
	for _, c := range []struct {
		args []string
		exit int
	}{
		{[]string{"-code", "typed-1"}, 1},                                           // no console
		{[]string{"-code", "typed-1", "-console", "http://console.example.com"}, 1}, // http
		{[]string{"-console", "console.example.com"}, 2},                            // no code
		{[]string{"-code", "x", "-console", "c.example.com", "-token", "t"}, 2},     // mixed
		{[]string{"-code", "x", "-from-installer", "a.msi"}, 2},
	} {
		errOut.Reset()
		if code := RunEnroll(c.args, strings.NewReader(""), &out, &errOut); code != c.exit {
			t.Errorf("%v: exit %d, want %d: %s", c.args, code, c.exit, errOut.String())
		}
		if strings.Contains(errOut.String(), "typed-1") {
			t.Errorf("%v: the code was printed", c.args)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
		t.Error("a refused code wrote a token file")
	}

	// A configured agent ignores the code without failing the install.
	enrollConfig(t, &config.Config{Path: filepath.Join(dir, "config.json"), SupabaseURL: "https://enrolled.example.com"})
	out.Reset()
	if code := RunEnroll([]string{"-code", "https://console.example.com#typed-1"}, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already configured") {
		t.Errorf("configured agent: exit %d %q", code, out.String())
	}
}

// A config.json that can't be read doesn't fail an installer's code: an
// upgrade must not roll back over a code it wouldn't use (#623 review).
// An admin's token still fails, as before.
func TestRunEnroll_InstallerCodeWithUnreadableConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(dir, "SentinelGo-console.example.com_code-1.pkg")
	if err := os.WriteFile(pkg, []byte("xar!"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-from-installer", pkg, "-config", cfgPath},
		{"-code", "https://console.example.com#code-1", "-config", cfgPath},
	} {
		var out, errOut bytes.Buffer
		if code := RunEnroll(args, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "can't be read") {
			t.Errorf("%v: exit %d, %q %q", args[0], code, out.String(), errOut.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, enrollment.FileName)); err == nil {
		t.Error("a token file was written")
	}
	var out, errOut bytes.Buffer
	if code := RunEnroll([]string{"-token", "t", "-console", "https://console.example.com", "-config", cfgPath}, nil, &out, &errOut); code != 1 {
		t.Errorf("an admin's token with an unreadable config: exit %d, want 1", code)
	}
}
