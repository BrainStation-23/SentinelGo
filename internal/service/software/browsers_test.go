package software

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const firefoxAddons = `{"schemaVersion":37,"addons":[
 {"id":"uBlock0@raymondhill.net","version":"1.60.0","type":"extension","location":"app-profile",
  "path":"\\\\evil\\share\\x.xpi","installDate":1730000000000,"defaultLocale":{"name":"uBlock Origin"}},
 {"id":"policy@corp.example","version":"2.0","type":"extension","location":"app-global","defaultLocale":null},
 {"id":"theme@mozilla.org","version":"1.0","type":"theme","location":"app-profile"},
 {"id":"formautofill@mozilla.org","version":"1.0.1","type":"extension","location":"app-builtin"},
 {"id":"addons-search@mozilla.com","version":"2.0","type":"extension","location":"app-system-defaults"},
 {"id":7},
 "junk"
]}`

func putFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanFirefoxProfile_PackedAddons(t *testing.T) {
	profile := t.TempDir()
	putFile(t, filepath.Join(profile, "extensions.json"), firefoxAddons)
	// An unpacked add-on is in extensions.json too, so it isn't read twice.
	writeManifest(t, filepath.Join(profile, "extensions", "uBlock0@raymondhill.net"), "x", "9")

	got := scanFirefoxProfile(profile, sourceFirefoxExt)
	if len(got) != 2 {
		t.Fatalf("got %d add-ons, want 2: %+v", len(got), got)
	}
	u := got[0]
	if u.Name != "uBlock0@raymondhill.net" || u.DisplayName != "uBlock Origin" || u.InstalledVersion != "1.60.0" ||
		u.Source != sourceFirefoxExt || u.FirstSeenAt != "2024-10-27T03:33:20Z" {
		t.Errorf("unexpected add-on: %+v", u)
	}
	if !strings.HasPrefix(u.FilePath, profile) {
		t.Errorf("FilePath %q comes from the add-on list, not from the profile", u.FilePath)
	}
	if got[1].DisplayName != "policy@corp.example" {
		t.Errorf("an add-on without a name should show its id, got %q", got[1].DisplayName)
	}
}

func TestScanFirefoxProfile_FallsBackToUnpacked(t *testing.T) {
	for name, body := range map[string]string{"missing": "", "malformed": `{"addons":`, "not an add-on list": `{}`} {
		t.Run(name, func(t *testing.T) {
			profile := t.TempDir()
			if body != "" {
				putFile(t, filepath.Join(profile, "extensions.json"), body)
			}
			writeManifest(t, filepath.Join(profile, "extensions", "dev@example"), "Dev", "0.1")
			got := scanFirefoxProfile(profile, sourceLibreWolfExt)
			if len(got) != 1 || got[0].Name != "dev@example" || got[0].Source != sourceLibreWolfExt {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestReadFileMax(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	putFile(t, p, "12345")
	if _, err := readFileMax(p, 4); err == nil {
		t.Error("a file over the limit was read")
	}
	if b, err := readFileMax(p, 5); err != nil || string(b) != "12345" {
		t.Errorf("got %q, %v", b, err)
	}
	if _, err := readFileMax(filepath.Dir(p), 5); err == nil {
		t.Error("a directory was read")
	}
}

// Every other browser of this OS is found in its default and numbered
// profiles, for every user.
func TestAppendExtensions_OtherBrowsers(t *testing.T) {
	home := t.TempDir()
	orig := userHomeDirs
	userHomeDirs = func() []string { return []string{home} }
	t.Cleanup(func() { userHomeDirs = orig })

	real := func(rel string) string { return filepath.Join(home, strings.ReplaceAll(rel, "*", "x")) }
	var want []string
	for _, b := range otherChromiumBrowsers() {
		for _, d := range b.dirs {
			writeManifest(t, filepath.Join(real(d), "Default", "Extensions", "abc", "1.0_0"), "Ext", "1.0")
			writeManifest(t, filepath.Join(real(d), "Profile 2", "Extensions", "def", "1.0_0"), "Ext", "1.0")
			want = append(want, b.source, b.source)
		}
	}
	for _, b := range otherFirefoxBrowsers() {
		for _, d := range b.dirs {
			putFile(t, filepath.Join(real(d), "extensions.json"), firefoxAddons)
			want = append(want, b.source, b.source)
		}
	}
	var got []SoftwareInfo
	(&SoftwareService{}).appendExtensions(&got)
	assertKnownSource(t, got)
	var sources []string
	for _, g := range got {
		sources = append(sources, g.Source)
	}
	slices.Sort(sources)
	slices.Sort(want)
	if !slices.Equal(sources, want) {
		t.Errorf("sources\n got  %v\n want %v", sources, want)
	}
	if runtime.GOOS == "linux" && len(firefoxProfileGlobs(home)) != 4 {
		t.Errorf("Firefox profiles: %v", firefoxProfileGlobs(home))
	}
}

func FuzzParseFirefoxAddons(f *testing.F) {
	f.Add([]byte(firefoxAddons))
	f.Add([]byte(`{"addons":[null]}`))
	f.Add([]byte(`[`))
	f.Fuzz(func(t *testing.T, data []byte) {
		addons, _ := parseFirefoxAddons(data)
		for _, a := range addons {
			if a.ID == "" || a.Type != "extension" {
				t.Fatalf("unusable add-on: %+v", a)
			}
		}
	})
}
