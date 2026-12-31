package display

import "testing"

// Without xrandr and edid-decode, a connected monitor whose EDID can't be
// read must not get made-up details (#734).
func TestGetDisplays_CommandsFail(t *testing.T) {
	stubLinuxDisplayCommands(t, nil)
	root := stubLinuxDisplaySysfs(t)
	addDRMConnector(t, root, "card0-DP-1", nil)
	for _, d := range getDisplays() {
		if d.Resolution != "" || d.RefreshRate != 0 {
			t.Errorf("details nobody read: %+v", d)
		}
	}
}
