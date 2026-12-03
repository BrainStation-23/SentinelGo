package mdmenroll

import (
	"testing"
	"unsafe"
)

func TestSessionFlagsLocked(t *testing.T) {
	for _, tc := range []struct {
		level         uint32
		flags         int32
		locked, known bool
	}{
		{1, 0, true, true},    // WTS_SESSIONSTATE_LOCK
		{1, 1, false, true},   // WTS_SESSIONSTATE_UNLOCK
		{1, -1, false, false}, // WTS_SESSIONSTATE_UNKNOWN
		{2, 0, false, false},  // not level 1
	} {
		if l, k := sessionFlagsLocked(tc.level, tc.flags); l != tc.locked || k != tc.known {
			t.Errorf("sessionFlagsLocked(%d, %d) = %v, %v; want %v, %v", tc.level, tc.flags, l, k, tc.locked, tc.known)
		}
	}
}

// SessionFlags sits at offset 16 of WTSINFOEXW: the level, padding to the
// union's 8-byte alignment, then SessionId and SessionState.
func TestWTSInfoExHeadLayout(t *testing.T) {
	var h wtsInfoExHead
	if off := unsafe.Offsetof(h.SessionFlags); off != 16 {
		t.Errorf("SessionFlags at offset %d, want 16", off)
	}
}

// The console session as this test runs: whatever it is, the call must not
// fail on a real session ID or panic on a bad one.
func TestConsoleLocked_Smoke(t *testing.T) {
	if _, known := ConsoleLocked("not a number"); known {
		t.Error("a non-numeric session ID was read")
	}
	if s, ok := ConsoleSession(); ok {
		locked, known := ConsoleLocked(s.ID)
		t.Logf("console session %s: locked=%v known=%v", s.ID, locked, known)
	}
}
