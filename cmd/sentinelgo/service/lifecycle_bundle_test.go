package service

import (
	"os"
	"path/filepath"
	"testing"

	"sentinelgo/internal/macbundle"
)

// Installing from the bundle removes the bare binary and its backup;
// installing the bare binary removes the bundle; anything else leaves both
// alone (#693).
func TestRemoveOtherLayout(t *testing.T) {
	for _, tc := range []struct {
		exe           string
		bareRemoved   bool
		bundleRemoved bool
	}{
		{macbundle.BundleBinary, true, false},
		{macbundle.LegacyBinary, false, true},
		{"/tmp/sentinelgo", false, false},
	} {
		dir := t.TempDir()
		files := []string{filepath.Join(dir, "sentinelgo"), filepath.Join(dir, "sentinelgo.backup")}
		bundle := filepath.Join(dir, "SentinelGo.app")
		exe := filepath.Join(bundle, "Contents", "MacOS", "sentinelgo")
		if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range append(files, exe) {
			if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		prevExe, prevFiles, prevBundle := selfExe, legacyBinaries, bundleDir
		selfExe = func() (string, error) { return tc.exe, nil }
		legacyBinaries, bundleDir = files, bundle
		removeOtherLayout()
		removeOtherLayout() // already gone: no error
		selfExe, legacyBinaries, bundleDir = prevExe, prevFiles, prevBundle

		for _, f := range files {
			_, err := os.Stat(f)
			if gone := os.IsNotExist(err); gone != tc.bareRemoved {
				t.Errorf("run from %s: %s removed = %v, want %v", tc.exe, f, gone, tc.bareRemoved)
			}
		}
		_, err := os.Stat(bundle)
		if gone := os.IsNotExist(err); gone != tc.bundleRemoved {
			t.Errorf("run from %s: bundle removed = %v, want %v", tc.exe, gone, tc.bundleRemoved)
		}
	}
}

// The LaunchDaemon runs the binary that installs itself when it is at an
// install location, so a bare binary put in place over a bundle Mac isn't
// replaced by the bundle's (#693).
func TestInstallTarget(t *testing.T) {
	prev := selfExe
	t.Cleanup(func() { selfExe = prev })
	for _, exe := range []string{macbundle.BundleBinary, macbundle.LegacyBinary} {
		selfExe = func() (string, error) { return exe, nil }
		if got := installTarget(); got != exe {
			t.Errorf("run from %s: installTarget() = %s", exe, got)
		}
	}
	// Elsewhere (a download folder): whatever is installed. No bundle on the
	// test machine, so the bare binary.
	selfExe = func() (string, error) { return "/tmp/x/sentinelgo", nil }
	if got := installTarget(); got != macbundle.InstalledBinary() {
		t.Errorf("run from /tmp: installTarget() = %s, want %s", got, macbundle.InstalledBinary())
	}
}
