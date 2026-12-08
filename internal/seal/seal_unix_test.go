//go:build linux || darwin

package seal

import "testing"

// stubTool stands in for the OS tool for one test.
func stubTool(t *testing.T, root bool, run func(stdin []byte, name string, args ...string) ([]byte, error)) {
	t.Helper()
	savedRun, savedRoot, savedExists := runCmd, isRoot, firstExisting
	runCmd = run
	isRoot = func() bool { return root }
	firstExisting = func(paths ...string) string { return paths[0] }
	t.Cleanup(func() { runCmd, isRoot, firstExisting = savedRun, savedRoot, savedExists })
}

// Without root the data is still kept, labelled plain.
func TestSeal_NotRootFallsBackToPlain(t *testing.T) {
	stubTool(t, false, func([]byte, string, ...string) ([]byte, error) {
		t.Fatal("the tool ran without root")
		return nil, nil
	})
	blob, err := Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := BackendOf(blob); b != Plain {
		t.Fatalf("backend %s, want plain", b)
	}
}
