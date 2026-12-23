package mdm

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"sentinelgo/internal/macbundle"
)

func TestClassifySignature(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts sigFacts
		want  string
	}{
		{"unsigned", sigFacts{}, SigUnsigned},
		{"unsigned ignores flags", sigFacts{flags: codeSigFlagAdhoc}, SigUnsigned},
		{"adhoc", sigFacts{signed: true, flags: codeSigFlagAdhoc}, SigAdhoc},
		{"go linker on arm64", sigFacts{signed: true, flags: codeSigFlagAdhoc | codeSigFlagLinkerSigned}, SigAdhoc},
		{"linker-signed only", sigFacts{signed: true, flags: codeSigFlagLinkerSigned}, SigAdhoc},
		{"adhoc wins over developer id", sigFacts{signed: true, flags: codeSigFlagAdhoc, developerID: true}, SigAdhoc},
		{"developer id", sigFacts{signed: true, flags: 0x10000, developerID: true}, SigDeveloperID},
		{"other apple certificate", sigFacts{signed: true}, SigOther},
	} {
		if got := classifySignature(tc.facts); got != tc.want {
			t.Errorf("%s: classifySignature(%+v) = %q, want %q", tc.name, tc.facts, got, tc.want)
		}
	}
}

func TestBundlePath(t *testing.T) {
	for _, tc := range []struct{ exe, want string }{
		{"/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo", "/opt/sentinelgo/SentinelGo.app"},
		{"/Applications/My Agent.app/Contents/MacOS/sentinelgo", "/Applications/My Agent.app"},
		{"/opt/sentinelgo/sentinelgo", "/opt/sentinelgo/sentinelgo"},
		{"/opt/x/Contents/MacOS/sentinelgo", "/opt/x/Contents/MacOS/sentinelgo"},           // not a .app
		{"/opt/X.app/Resources/MacOS/sentinelgo", "/opt/X.app/Resources/MacOS/sentinelgo"}, // not Contents
		{"/opt/X.app/Contents/bin/sentinelgo", "/opt/X.app/Contents/bin/sentinelgo"},       // not MacOS
		{"/.app/Contents/MacOS/sentinelgo", "/.app/Contents/MacOS/sentinelgo"},             // no bundle name
	} {
		if got := filepath.ToSlash(bundlePath(tc.exe)); got != tc.want {
			t.Errorf("bundlePath(%q) = %q, want %q", tc.exe, got, tc.want)
		}
	}
}

func TestFDAState(t *testing.T) {
	yes, no := true, false
	if got := fdaState(&yes); got != FDAGranted {
		t.Errorf("granted: %q", got)
	}
	if got := fdaState(&no); got != FDADenied {
		t.Errorf("denied: %q", got)
	}
	if got := fdaState(nil); got != FDAUnknown {
		t.Errorf("unknown: %q", got)
	}
}

// The install status (#693): a bare binary runs no checks; from the bundle a
// rejected signature is reported invalid, a check that couldn't run unknown.
func TestReadBundleStatus(t *testing.T) {
	expires := time.Date(2027, 12, 21, 10, 0, 0, 0, time.FixedZone("x", 3600))
	noCheck := func(string) error { t.Error("checked a bare binary"); return nil }
	noExpiry := func(string) (time.Time, error) { t.Error("read a profile for a bare binary"); return time.Time{}, nil }
	if st := readBundleStatus("/opt/sentinelgo/sentinelgo", noCheck, noExpiry); st.layout != macbundle.LayoutBare || st.valid != nil || st.expires != nil {
		t.Errorf("bare: %+v", st)
	}

	exe := "/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo"
	for _, tc := range []struct {
		name      string
		verifyErr error
		expiryErr error
		valid     string // "true", "false" or "nil"
		expires   string
	}{
		{"valid", nil, nil, "true", "2027-12-21T09:00:00Z"},
		{"invalid", fmt.Errorf("%w: sealed resource missing", macbundle.ErrInvalid), nil, "false", "2027-12-21T09:00:00Z"},
		{"check didn't run", errors.New("codesign: no such file"), nil, "nil", "2027-12-21T09:00:00Z"},
		{"no profile", nil, errors.New("no such file"), "true", ""},
	} {
		var checked string
		st := readBundleStatus(exe,
			func(b string) error { checked = filepath.ToSlash(b); return tc.verifyErr },
			func(string) (time.Time, error) { return expires, tc.expiryErr })
		valid := "nil"
		if st.valid != nil {
			valid = fmt.Sprint(*st.valid)
		}
		got := ""
		if st.expires != nil {
			got = *st.expires
		}
		if st.layout != macbundle.LayoutBundle || valid != tc.valid || got != tc.expires || checked != "/opt/sentinelgo/SentinelGo.app" {
			t.Errorf("%s: %+v (valid %s, expires %q, checked %q)", tc.name, st, valid, got, checked)
		}
	}
}
