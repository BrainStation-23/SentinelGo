package service

import (
	"os"
	"path/filepath"
	"testing"

	"sentinelgo/internal/macbundle"
)

// Installing from the bundle removes the bare binary and its backup (#693);
// a bare binary installing itself leaves them alone.
func TestRemoveLegacyBinary(t *testing.T) {
	for _, tc := range []struct {
		exe     string
		removed bool
	}{{macbundle.BundleBinary, true}, {macbundle.LegacyBinary, false}} {
		dir := t.TempDir()
		files := []string{filepath.Join(dir, "sentinelgo"), filepath.Join(dir, "sentinelgo.backup")}
		for _, f := range files {
			if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		prevExe, prevFiles := selfExe, legacyBinaries
		selfExe = func() (string, error) { return tc.exe, nil }
		legacyBinaries = files
		removeLegacyBinary()
		removeLegacyBinary() // already gone: no error
		selfExe, legacyBinaries = prevExe, prevFiles

		for _, f := range files {
			_, err := os.Stat(f)
			if gone := os.IsNotExist(err); gone != tc.removed {
				t.Errorf("run from %s: %s removed = %v, want %v", tc.exe, f, gone, tc.removed)
			}
		}
	}
}
