package macbundle

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOf(t *testing.T) {
	for exe, want := range map[string]string{
		"/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo": "/opt/sentinelgo/SentinelGo.app",
		"/x/Other.app/Contents/MacOS/tool":                         "/x/Other.app",
		"/opt/sentinelgo/sentinelgo":                               "",
		"/x/.app/Contents/MacOS/tool":                              "",
		"/x/SentinelGo.app/Contents/Resources/sentinelgo":          "",
		"/x/SentinelGo/Contents/MacOS/sentinelgo":                  "",
	} {
		got, ok := Of(exe)
		got = filepath.ToSlash(got)
		if got != want || ok != (want != "") {
			t.Errorf("Of(%q) = %q, %v; want %q", exe, got, ok, want)
		}
		wantLayout := LayoutBare
		if want != "" {
			wantLayout = LayoutBundle
		}
		if l := Layout(exe); l != wantLayout {
			t.Errorf("Layout(%q) = %q, want %q", exe, l, wantLayout)
		}
	}
	if b, ok := Of(BundleBinary); !ok || filepath.ToSlash(b) != BundlePath {
		t.Errorf("Of(BundleBinary) = %q, %v", b, ok)
	}
}

// The bundle's binary wins once the bundle is installed.
func TestInstalledBinary(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := statFn
	t.Cleanup(func() { statFn = prev })

	statFn = func(string) (fs.FileInfo, error) { return os.Stat(file) }
	if got := InstalledBinary(); got != BundleBinary {
		t.Errorf("with the bundle: %q", got)
	}
	statFn = func(string) (fs.FileInfo, error) { return os.Stat(dir) } // a folder isn't the binary
	if got := InstalledBinary(); got != LegacyBinary {
		t.Errorf("folder: %q", got)
	}
	statFn = func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist }
	if got := InstalledBinary(); got != LegacyBinary {
		t.Errorf("without the bundle: %q", got)
	}
}

const profileHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AppIDName</key>
	<string>SentinelGo agent</string>
	<key>Entitlements</key>
	<dict>
		<key>ExpirationDate</key>
		<date>2000-01-01T00:00:00Z</date>
		<key>com.apple.developer.endpoint-security.client</key>
		<true/>
	</dict>
	<key>DeveloperCertificates</key>
	<array><data>AAAA</data></array>
`

func TestParseProfileExpiry(t *testing.T) {
	got, err := parseProfileExpiry([]byte(profileHead + `	<key>ExpirationDate</key>
	<date>2027-12-01T10:30:00Z</date>
	<key>TeamIdentifier</key>
	<array><string>MG2L3YQ533</string></array>
</dict>
</plist>`))
	if want := time.Date(2027, 12, 1, 10, 30, 0, 0, time.UTC); err != nil || !got.Equal(want) {
		t.Errorf("parseProfileExpiry = %v, %v; want %v (the top-level date, not the nested one)", got, err, want)
	}

	for name, doc := range map[string]string{
		"missing":       profileHead + "</dict></plist>",
		"only nested":   profileHead + "<key>Name</key><string>x</string></dict></plist>",
		"bad date":      profileHead + "<key>ExpirationDate</key><date>soon</date></dict></plist>",
		"not after key": profileHead + "<key>Name</key><date>2027-12-01T10:30:00Z</date></dict></plist>",
		"not xml":       "garbage",
	} {
		if _, err := parseProfileExpiry([]byte(doc)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// fakeBundle is a minimal SentinelGo.app with a profile and a symlink.
func fakeBundle(t *testing.T) string {
	t.Helper()
	b := filepath.Join(t.TempDir(), "SentinelGo.app")
	for p, data := range map[string]string{
		"Contents/Info.plist":                   "<plist/>",
		"Contents/MacOS/sentinelgo":             "old binary",
		"Contents/embedded.provisionprofile":    "profile",
		"Contents/_CodeSignature/CodeResources": "seal",
		// An update in its health window leaves these next to the binary.
		"Contents/MacOS/sentinelgo.backup":          "backup",
		"Contents/MacOS/sentinelgo-update-watchdog": "watchdog",
	} {
		full := filepath.Join(b, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// copyTree keeps symlinks as symlinks, with their targets as written.
func TestCopyTree_Symlink(t *testing.T) {
	bundle := fakeBundle(t)
	if err := os.Symlink("Info.plist", filepath.Join(bundle, "Contents", "PkgInfo")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	dst := filepath.Join(t.TempDir(), "copy")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(bundle, dst); err != nil {
		t.Fatal(err)
	}
	if link, err := os.Readlink(filepath.Join(dst, "Contents", "PkgInfo")); err != nil || link != "Info.plist" {
		t.Errorf("link = %q, %v", link, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "Contents", "MacOS", "sentinelgo")); string(b) != "old binary" {
		t.Errorf("copied binary = %q", b)
	}
}

// exitError is a real *exec.ExitError: what a tool that ran and failed
// returns. The test binary runs itself as a helper that exits 1.
func exitError(t *testing.T) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperExit$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), "MACBUNDLE_HELPER_EXIT=1")
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("helper: %v, want an exit error", err)
	}
	return err
}

// TestHelperExit is exitError's helper process.
func TestHelperExit(t *testing.T) {
	if os.Getenv("MACBUNDLE_HELPER_EXIT") == "1" {
		os.Exit(1)
	}
}

func useTools(t *testing.T, goosName string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) {
	t.Helper()
	prevOS, prevRun := goos, runTool
	goos, runTool = goosName, run
	t.Cleanup(func() { goos, runTool = prevOS, prevRun })
}

// VerifyWithBinary checks a copy of the bundle with the new binary in it,
// and leaves the bundle and its folder as they were.
func TestVerifyWithBinary(t *testing.T) {
	bundle := fakeBundle(t)
	newBin := filepath.Join(t.TempDir(), "sentinelgo-darwin-arm64-app")
	if err := os.WriteFile(newBin, []byte("new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		toolErr error
		invalid bool
	}{
		{"valid", nil, false},
		{"broken seal", exitError(t), true},
		{"codesign didn't run", errors.New("fork/exec /usr/bin/codesign: no such file"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checked string
			useTools(t, "darwin", func(_ context.Context, name string, args ...string) ([]byte, error) {
				trial := args[len(args)-1]
				if name != "codesign" || trial == bundle {
					t.Errorf("ran %s %v; want codesign on a copy", name, args)
				}
				got, _ := os.ReadFile(filepath.Join(trial, "Contents", "MacOS", "sentinelgo"))
				profile, _ := os.ReadFile(filepath.Join(trial, "Contents", "embedded.provisionprofile"))
				checked = string(got) + "|" + string(profile)
				if left, _ := os.ReadDir(filepath.Join(trial, "Contents", "MacOS")); len(left) != 1 {
					t.Errorf("checked a frame with extra files: %v", left)
				}
				if tc.toolErr != nil {
					return []byte("a sealed resource is missing or invalid\nmore"), tc.toolErr
				}
				return nil, nil
			})
			err := VerifyWithBinary(context.Background(), bundle, newBin)
			if (err == nil) != (tc.toolErr == nil) || errors.Is(err, ErrInvalid) != tc.invalid {
				t.Errorf("VerifyWithBinary = %v, want invalid %v", err, tc.invalid)
			}
			if err != nil && !strings.Contains(err.Error(), "sealed resource") {
				t.Errorf("error lacks codesign's reason: %v", err)
			}
			if checked != "new binary|profile" {
				t.Errorf("checked %q, want the new binary in a copy of the frame", checked)
			}
			if b, _ := os.ReadFile(filepath.Join(bundle, "Contents", "MacOS", "sentinelgo")); string(b) != "old binary" {
				t.Error("the installed bundle was changed")
			}
			left, _ := os.ReadDir(filepath.Dir(bundle))
			if len(left) != 1 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

func TestUnsupportedOffMacOS(t *testing.T) {
	useTools(t, "linux", func(context.Context, string, ...string) ([]byte, error) {
		t.Error("ran a tool off macOS")
		return nil, nil
	})
	if err := Verify(context.Background(), "/x"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Verify: %v", err)
	}
	if err := VerifyWithBinary(context.Background(), "/x", "/y"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("VerifyWithBinary: %v", err)
	}
	if _, err := ProfileExpiry(context.Background(), "/x"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ProfileExpiry: %v", err)
	}
}

func TestProfileExpiry(t *testing.T) {
	useTools(t, "darwin", func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "security" || strings.Join(args, " ") != "cms -D -i /p" {
			t.Errorf("ran %s %v", name, args)
		}
		return []byte(profileHead + "<key>ExpirationDate</key><date>2028-01-02T03:04:05Z</date></dict></plist>"), nil
	})
	got, err := ProfileExpiry(context.Background(), "/p")
	if err != nil || got.Year() != 2028 {
		t.Errorf("ProfileExpiry = %v, %v", got, err)
	}
}
