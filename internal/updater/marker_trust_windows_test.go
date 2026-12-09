//go:build windows

package updater

import (
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/config"
)

// A marker someone other than SYSTEM or an administrator may write is
// refused, however well-formed: they could change it after the check.
func TestReadMarker_RefusesAMarkerOthersCanWrite(t *testing.T) {
	dir := t.TempDir()
	markerPath := filepath.Join(dir, markerFileName)
	if err := writeJSONAtomic(markerPath, withPaths(Marker{FromVersion: "v1.0.0", ToVersion: "v2.0.0"}, dir)); err != nil {
		t.Fatal(err)
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me.User.Sid.String() + ")(A;;FW;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(markerPath, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMarker(markerPath); !errors.Is(err, config.ErrUntrusted) {
		t.Fatalf("ReadMarker: %v, want ErrUntrusted", err)
	}
}
