package software

import (
	"errors"
	"testing"
)

// stubCollectCmd replaces the enumeration commands by their name.
func stubCollectCmd(t *testing.T, run func(name string) ([]byte, error)) {
	t.Helper()
	orig := runCollectCmd
	runCollectCmd = func(name string, _ ...string) ([]byte, error) { return run(name) }
	t.Cleanup(func() { runCollectCmd = orig })
}

// When the package queries fail or print rubbish, the scan says it is
// incomplete, so the stored list isn't pruned to an empty one (#734).
func TestPlatformSoftware_FailingCommands(t *testing.T) {
	stubCollectCmd(t, func(string) ([]byte, error) { return nil, errors.New("exit status 1") })
	list, complete := (&SoftwareService{}).platformSoftware()
	if complete {
		t.Error("complete = true although every command failed")
	}
	for _, sw := range list { // browser extensions are read from files
		if sw.Type == sourceApplications || sw.Type == sourceHomebrew {
			t.Errorf("package from a failed command: %+v", sw)
		}
	}
}
