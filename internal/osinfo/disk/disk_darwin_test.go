package disk

import (
	"errors"
	"testing"
)

// TestGetDisks_Integration calls the real Get() which shells out to system_profiler and fdesetup.
// Run with: go test ./internal/osinfo/disk/ (omit -short to execute).
func TestGetDisks_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real disk collection (shells out to system_profiler) in -short mode")
	}
	disks := Get()
	if len(disks) == 0 {
		t.Fatal("Get() returned no disks")
	}
	for i, d := range disks {
		if d.Capacity == 0 {
			t.Errorf("disks[%d].Capacity is 0", i)
		}
		if d.DriveType == "" {
			t.Errorf("disks[%d].DriveType is empty", i)
		}
		if d.HealthStatus == "" {
			t.Errorf("disks[%d].HealthStatus is empty", i)
		}
		if d.InterfaceType == "" {
			t.Errorf("disks[%d].InterfaceType is empty", i)
		}
		if d.EncryptionStatus == "" {
			t.Errorf("disks[%d].EncryptionStatus is empty", i)
		}
		t.Logf("disk[%d]: %s | type=%s iface=%s health=%s enc=%s/%s mount=%s fs=%s",
			i, d.Description, d.DriveType, d.InterfaceType, d.HealthStatus,
			d.EncryptionStatus, d.EncryptionType, d.MountPoint, d.FileSystem)
		logPartitions(t, i, d)
	}
}

func TestGetDisks_CommandsFail(t *testing.T) {
	orig := runCommand
	t.Cleanup(func() { runCommand = orig })
	fail := func(string, ...string) (string, error) { return "", errors.New("command failed") }
	runCommand = fail
	if disks := getDisks(); len(disks) != 0 {
		t.Errorf("system_profiler failed: got %+v, want none", disks)
	}
	// Only fdesetup and diskutil fail: nothing definite about encryption.
	runCommand = func(name string, args ...string) (string, error) {
		if name == "system_profiler" && args[0] == "SPStorageDataType" {
			return `{"SPStorageDataType":[{"_name":"Macintosh HD","bsd_name":"disk3s1","size_in_bytes":1000,"free_space_in_bytes":400,"mount_point":"/"}]}`, nil
		}
		return fail(name, args...)
	}
	disks := getDisks()
	if len(disks) != 1 || disks[0].EncryptionStatus != "unknown" || disks[0].EncryptionType != "unknown" ||
		len(disks[0].Partitions) != 0 || disks[0].FreeCapacity != 400 {
		t.Errorf("got %+v, want one disk with unknown encryption", disks)
	}
}
