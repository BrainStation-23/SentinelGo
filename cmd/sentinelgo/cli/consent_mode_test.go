package cli

import (
	"bytes"
	"path/filepath"
	"testing"

	"sentinelgo/internal/consent"
)

func TestHandleConsentMode(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	old := isElevated
	t.Cleanup(func() { isElevated = old })

	isElevated = func() bool { return false }
	var out, errOut bytes.Buffer
	if code := HandleConsentMode(cfgPath, "custodian", &out, &errOut); code != 1 {
		t.Fatalf("not elevated: exit %d, want 1 (%s)", code, errOut.String())
	}
	if got := consent.LoadMode(consent.ModePath(cfgPath)); got != consent.ModeOwner {
		t.Fatalf("mode = %s after a refused change", got)
	}

	isElevated = func() bool { return true }
	if code := HandleConsentMode(cfgPath, "bogus", &out, &errOut); code != 2 {
		t.Fatalf("bad value: exit %d, want 2", code)
	}
	if code := HandleConsentMode(cfgPath, "Custodian", &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if got := consent.LoadMode(consent.ModePath(cfgPath)); got != consent.ModeCustodian {
		t.Errorf("mode = %s, want custodian", got)
	}
	if code := HandleConsentMode(cfgPath, "owner", &out, &errOut); code != 0 {
		t.Fatalf("back to owner: exit %d", code)
	}
	if got := consent.LoadMode(consent.ModePath(cfgPath)); got != consent.ModeOwner {
		t.Errorf("mode = %s, want owner", got)
	}
}
