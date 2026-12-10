//go:build windows

package winsec_test

import (
	"testing"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/winsec"
)

// An account in the Administrators group is trusted as an owner: where
// Windows makes the account, not the group, the owner of what an
// administrator creates (the built-in Administrator, servers without
// UAC), install.bat's copy of config.json is theirs.
func TestIsAdministrator(t *testing.T) {
	for _, w := range []windows.WELL_KNOWN_SID_TYPE{windows.WinWorldSid, windows.WinBuiltinUsersSid, windows.WinLocalSystemSid} {
		sid, err := windows.CreateWellKnownSid(w)
		if err != nil {
			t.Fatal(err)
		}
		if winsec.IsAdministrator(sid) {
			t.Errorf("%s isn't a user account in Administrators", sid)
		}
	}

	tok := windows.GetCurrentProcessToken()
	me, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if me.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("running as SYSTEM")
	}
	got := winsec.IsAdministrator(me.User.Sid)
	// An elevated token is an administrator's (GitHub's runners run elevated).
	if tok.IsElevated() && !got {
		t.Errorf("the elevated running account %s isn't reported as an administrator", me.User.Sid)
	}
	t.Logf("running account %s: elevated %v, administrator %v", me.User.Sid, tok.IsElevated(), got)
}
