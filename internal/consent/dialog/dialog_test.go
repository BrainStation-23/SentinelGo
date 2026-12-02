package dialog

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseChoice(t *testing.T) {
	for in, want := range map[string]string{
		"allow\r\n": ChoiceAllow, "deny": ChoiceDeny, "dismiss": ChoiceDismiss,
		"": ChoiceDismiss, "Allow": ChoiceDismiss, "allow; rm": ChoiceDismiss,
	} {
		if got := parseChoice(in); got != want {
			t.Errorf("parseChoice(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClip(t *testing.T) {
	if got := clip("short"); got != "short" {
		t.Errorf("clip(short) = %q", got)
	}
	long := strings.Repeat("é", maxEnvText) // 2 bytes each
	got := clip(long)
	if !utf8.ValidString(got) || len(got) > maxEnvText+64 || !strings.Contains(got, "cut here") {
		t.Errorf("clip(long) = %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}
