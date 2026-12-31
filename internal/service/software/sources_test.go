package software

import (
	"slices"
	"testing"
)

// TestSourceContract pins every source value a collector can emit: the server
// (sentinel-ops) labels them by name, so a new one needs a label there too.
func TestSourceContract(t *testing.T) {
	want := []string{
		"app_store",
		"applications",
		"arc_extensions",
		"brave_extensions",
		"chrome_extensions",
		"chromium_extensions",
		"comet_extensions",
		"deb_packages",
		"edge_extensions",
		"firefox_extensions",
		"flatpak_packages",
		"homebrew",
		"homebrew_cask",
		"librewolf_extensions",
		"microsoft_store",
		"programs",
		"rpm_packages",
		"snap_packages",
		"vivaldi_extensions",
		"waterfox_extensions",
	}
	got := slices.Clone(allSources)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("source values changed:\n got  %v\n want %v\nadd a label for it on the server", got, want)
	}
}

// assertKnownSource fails unless every item carries a source from allSources.
func assertKnownSource(t *testing.T, items []SoftwareInfo) {
	t.Helper()
	for _, sw := range items {
		if !slices.Contains(allSources, sw.Source) {
			t.Errorf("%q has source %q, which is not in allSources", sw.Name, sw.Source)
		}
	}
}

func TestNormalizeArch(t *testing.T) {
	cases := map[string]string{
		"":             "",
		"(none)":       "",
		"-":            "",
		"arch_other":   "",
		"amd64":        "x64",
		"x86_64":       "x64",
		"X64":          "x64",
		"AMD64":        "x64",
		"arch_i64":     "x64",
		"i386":         "x86",
		"i686":         "x86",
		"X86":          "x86",
		"aarch64":      "arm64",
		"Arm64":        "arm64",
		"arch_arm":     "arm64",
		"arch_ios":     "arm64",
		"armhf":        "arm",
		"Arm":          "arm",
		"arch_arm_i64": "universal",
		"all":          "noarch",
		"noarch":       "noarch",
		"Neutral":      "noarch",
		"ppc64le":      "ppc64le",
		" s390x ":      "s390x",
	}
	for in, want := range cases {
		if got := normalizeArch(in); got != want {
			t.Errorf("normalizeArch(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStripEmail(t *testing.T) {
	cases := map[string]string{
		"Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>": "Ubuntu Developers",
		"Balena Ltd. <hello@balena.io>":                             "Balena Ltd.",
		"Igor Pavlov":                                               "Igor Pavlov",
		"  Spaced  ":                                                "Spaced",
		"<only@address>":                                            "",
		"":                                                          "",
	}
	for in, want := range cases {
		if got := stripEmail(in); got != want {
			t.Errorf("stripEmail(%q) = %q, want %q", in, got, want)
		}
	}
}
