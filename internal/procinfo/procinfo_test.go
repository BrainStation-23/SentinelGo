package procinfo_test

import (
	"testing"

	"sentinelgo/internal/procinfo"
)

func TestGetCheckpointPath(t *testing.T) {
	t.Parallel()

	path := procinfo.GetCheckpointPath()
	if path == "" {
		t.Error("GetCheckpointPath() returned empty string")
	}

	const expectedSuffix = "audit_checkpoint.json"
	if len(path) < len(expectedSuffix) || path[len(path)-len(expectedSuffix):] != expectedSuffix {
		t.Errorf("GetCheckpointPath() = %q, expected suffix %q", path, expectedSuffix)
	}
}

func TestFindProcesses_NoError(t *testing.T) {
	if _, err := procinfo.FindProcesses(); err != nil {
		t.Fatalf("FindProcesses() error: %v", err)
	}
}
