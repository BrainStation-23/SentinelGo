package procinfo

import "testing"

// White-box tests for the -version output parser and the agent selection.

func TestExtractVersionFromOutput_Found(t *testing.T) {
	got := extractVersionFromOutput("sentinelgo version: v1.2.3\n")
	if got != "v1.2.3" {
		t.Errorf("extractVersionFromOutput() = %q, want %q", got, "v1.2.3")
	}
}

func TestExtractVersionFromOutput_TrimsTrailingComma(t *testing.T) {
	got := extractVersionFromOutput("build info: version v1.2.3, commit abc123\n")
	if got != "v1.2.3" {
		t.Errorf("extractVersionFromOutput() = %q, want %q", got, "v1.2.3")
	}
}

func TestExtractVersionFromOutput_NoVersionLine(t *testing.T) {
	got := extractVersionFromOutput("some unrelated output\nwith no matching line\n")
	if got != "" {
		t.Errorf("extractVersionFromOutput() = %q, want empty string", got)
	}
}

func TestExtractVersionFromOutput_VersionWordButNoFollowingToken(t *testing.T) {
	got := extractVersionFromOutput("version")
	if got != "" {
		t.Errorf("extractVersionFromOutput() = %q, want empty string when version is the last token", got)
	}
}

func TestExtractVersionFromOutput_Empty(t *testing.T) {
	if got := extractVersionFromOutput(""); got != "" {
		t.Errorf("extractVersionFromOutput(\"\") = %q, want empty string", got)
	}
}
