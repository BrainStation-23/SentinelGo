package dialog

import (
	"slices"
	"strings"
	"testing"
)

func TestMsgButtons(t *testing.T) {
	for _, tc := range []struct {
		in, want []string
	}{
		{nil, []string{"OK"}},
		{[]string{"", "  "}, []string{"OK"}},
		{[]string{" Save now ", "Later"}, []string{"Save now", "Later"}},
		{[]string{"a", "b", "c"}, []string{"a", "b"}},
		{[]string{"OK", "OK", "Later"}, []string{"OK", "Later"}},
		{[]string{"two\nlines"}, []string{"two lines"}},
		{[]string{strings.Repeat("x", 40)}, []string{strings.Repeat("x", maxButtonLabel)}},
	} {
		if got := MsgButtons(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("MsgButtons(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMsgLevel(t *testing.T) {
	for in, want := range map[string]string{"": LevelInfo, "info": LevelInfo, "warning": LevelWarning, "error": LevelError, "critical": LevelInfo} {
		if got := msgLevel(in); got != want {
			t.Errorf("msgLevel(%q) = %q, want %q", in, got, want)
		}
	}
}
