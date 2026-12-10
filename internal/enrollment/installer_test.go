package enrollment

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinelgo/internal/thirdparty/certificatetag"
)

// fixtureMSI is a signed MSI from Omaha's certificate_tag test data.
const fixtureMSI = "testdata/signed.msi"

// tagPadding is the length a tag is zero-padded to. Omaha pads to 8206 so
// the signature stream stays out of the MSI's mini stream, which its MSI
// writer can't grow into; the console's tagger must do the same.
const tagPadding = 8206

// pad zero-pads a tag to tagPadding.
func pad(tag string) []byte {
	b := []byte(tag)
	if len(b) < tagPadding {
		b = append(b, make([]byte, tagPadding-len(b))...)
	}
	return b
}

// taggedMSI writes the fixture, tagged with tag (zero-padded as the
// console's tagger does), to dir/name and returns its path.
func taggedMSI(t *testing.T, dir, name, tag string) string {
	t.Helper()
	contents, err := os.ReadFile(fixtureMSI)
	if err != nil {
		t.Fatal(err)
	}
	if tag != "" {
		if contents, err = certificatetag.SetTag(contents, pad(tag)); err != nil {
			t.Fatalf("tagging the fixture: %v", err)
		}
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFromInstaller_SignatureTag(t *testing.T) {
	dir := t.TempDir()
	path := taggedMSI(t, dir, "download.msi", `{"v":1,"console":"https://console.example.com/","code":"code-123"}`)
	src, err := FromInstaller(path)
	if err != nil {
		t.Fatal(err)
	}
	if src.Token != "code-123" || src.ConsoleURL != "https://console.example.com" || src.Via != ViaTag || src.ServerURL != "" {
		t.Errorf("src = %+v", src)
	}

	// A second tag replaces the first rather than stacking.
	contents, _ := os.ReadFile(path)
	retagged, err := certificatetag.SetTag(contents, pad(`{"v":1,"console":"https://other.example.com","code":"code-456"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, retagged, 0o600); err != nil {
		t.Fatal(err)
	}
	if src, err = FromInstaller(path); err != nil || src.Token != "code-456" || src.ConsoleURL != "https://other.example.com" {
		t.Errorf("retagged: %+v %v", src, err)
	}
}

// The tag wins over a file name naming the same console; a bad tag is an
// error, not a fallback, and so is a tag naming another console than the
// file name, which is what the MSI's dialog shows (#623 review).
func TestFromInstaller_TagPrecedenceAndRefusals(t *testing.T) {
	dir := t.TempDir()
	path := taggedMSI(t, dir, "SentinelGo-Console.example.com_namecode.msi", `{"v":1,"console":"https://console.example.com:8443/t","code":"tagcode"}`)
	if src, err := FromInstaller(path); err != nil || src.Via != ViaTag || src.Token != "tagcode" {
		t.Errorf("tag and name, same console: %+v %v", src, err)
	}
	path = taggedMSI(t, dir, "SentinelGo-name.example.com_namecode.msi", `{"v":1,"console":"https://tag.example.com","code":"tagcode"}`)
	if src, err := FromInstaller(path); err == nil {
		t.Errorf("tag and name, different consoles: accepted %+v", src)
	}
	for name, tag := range map[string]string{
		"http console":  `{"v":1,"console":"http://console.example.com","code":"c"}`,
		"other version": `{"v":2,"console":"https://console.example.com","code":"c"}`,
		"no code":       `{"v":1,"console":"https://console.example.com"}`,
		"broken json":   `{"v":1,"console":`,
	} {
		path := taggedMSI(t, dir, "SentinelGo-name.example.com_namecode.msi", tag)
		if src, err := FromInstaller(path); err == nil || errors.Is(err, ErrNoToken) {
			t.Errorf("%s: accepted %+v (%v)", name, src, err)
		}
	}
}

// Without a tag, the file name carries the console and the code.
func TestFromInstaller_FileName(t *testing.T) {
	dir := t.TempDir()
	signed := taggedMSI(t, dir, "SentinelGo-console.example.com_Xy9-aB (1).msi", "")
	src, err := FromInstaller(signed)
	if err != nil || src.Token != "Xy9-aB" || src.ConsoleURL != "https://console.example.com" || src.Via != ViaFileName {
		t.Errorf("signed, untagged: %+v %v", src, err)
	}
	// An unsigned package (or a pkg, which has no tag) works by name too.
	pkg := filepath.Join(dir, "SentinelGo-console.example.com_code.pkg")
	if err := os.WriteFile(pkg, []byte("xar!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if src, err := FromInstaller(pkg); err != nil || src.Token != "code" || src.Via != ViaFileName {
		t.Errorf("pkg: %+v %v", src, err)
	}
	plain := taggedMSI(t, dir, "sentinelgo-windows-amd64.msi", "")
	if _, err := FromInstaller(plain); !errors.Is(err, ErrNoToken) {
		t.Errorf("generic name: %v", err)
	}
	if _, err := FromInstaller(filepath.Join(dir, "missing.msi")); err == nil {
		t.Error("a missing package isn't an error")
	}
}

func TestParseInstallerName(t *testing.T) {
	cases := []struct {
		name, host, code string
		ok               bool
	}{
		{"SentinelGo-console.example.com_Xy9aB.msi", "console.example.com", "Xy9aB", true},
		{"SentinelGo-console.example.com_Xy9aB.pkg", "console.example.com", "Xy9aB", true},
		{"SentinelGo-Console.Example.COM_Xy9aB.MSI", "console.example.com", "Xy9aB", true},
		// The prefix is matched with its case, as the MSI's dialog condition
		// matches it (#623 review): a name the agent reads always makes the
		// dialog show it, and a generic sentinelgo-… name never does.
		{"sentinelgo-console.example.com_Xy9aB.msi", "", "", false},
		{"SENTINELGO-console.example.com_Xy9aB.msi", "", "", false},
		{"SentinelGo-console.example.com_Xy9aB (1).msi", "console.example.com", "Xy9aB", true},
		{"SentinelGo-console.example.com_Xy9aB(12).pkg", "console.example.com", "Xy9aB", true},
		{"SentinelGo-c.example.com_a_b-c.d~e.msi", "c.example.com", "a_b-c.d~e", true},
		{"SentinelGo-Xy9aB.msi", "", "", false},                // no console
		{"SentinelGo-localhost_Xy9aB.msi", "", "", false},      // not a DNS name
		{"SentinelGo-console.example.com_.msi", "", "", false}, // no code
		{"SentinelGo-console.example.com_Xy9aB.exe", "", "", false},
		{"SentinelGo-bad..host.com_Xy9aB.msi", "", "", false},
		{"SentinelGo--host.example.com_Xy9aB.msi", "", "", false},
		{"Setup-console.example.com_Xy9aB.msi", "", "", false},
		{"SentinelGo-console.example.com_Xy9 aB.msi", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		host, code, ok := parseInstallerName(c.name)
		if host != c.host || code != c.code || ok != c.ok {
			t.Errorf("parseInstallerName(%q) = (%q, %q, %v), want (%q, %q, %v)", c.name, host, code, ok, c.host, c.code, c.ok)
		}
	}
}

func TestParseTag(t *testing.T) {
	// A marker before the JSON and zero padding after it are skipped.
	raw := append([]byte("Gact2.0Omaha\x01\x00"+`{"v":1,"console":"https://c.example.com","code":"k"}`), make([]byte, 300)...)
	src, err := parseTag(raw)
	if err != nil || src.Token != "k" || src.ConsoleURL != "https://c.example.com" {
		t.Errorf("%+v %v", src, err)
	}
	if _, err := parseTag(bytes.Repeat([]byte{0}, 256)); !errors.Is(err, ErrNoToken) {
		t.Errorf("empty tag: %v", err)
	}
	// A tag that is there but isn't one JSON object is an error, not a
	// fallback to the file name.
	for name, raw := range map[string]string{
		"not JSON":      "Gact2.0Omaha garbage",
		"broken JSON":   `{"v":1,"console":`,
		"trailing data": `{"v":1,"console":"https://c.example.com","code":"k"} extra`,
		"two objects":   `{"v":1,"console":"https://c.example.com","code":"k"}{"v":1}`,
	} {
		if _, err := parseTag([]byte(raw)); err == nil || errors.Is(err, ErrNoToken) {
			t.Errorf("%s: parseTag = %v, want an error", name, err)
		}
	}
}

// A code typed into the MSI's dialog (#613): pasted with its console, or
// bare with the console's address.
func TestFromCode(t *testing.T) {
	for _, c := range []struct {
		name, code, console string
		wantCode, wantURL   string
	}{
		{"pasted", "https://console.example.com#abc-123", "", "abc-123", "https://console.example.com"},
		{"pasted with slash and spaces", "  https://console.example.com/#abc-123 ", "", "abc-123", "https://console.example.com"},
		{"pasted under a path", "https://example.com/console#abc", "", "abc", "https://example.com/console"},
		{"pasted, same console typed", "https://console.example.com#abc", "Console.Example.com", "abc", "https://console.example.com"},
		{"bare with host", "abc", "console.example.com", "abc", "https://console.example.com"},
		{"bare with https", "abc", "https://console.example.com/", "abc", "https://console.example.com"},
	} {
		src, err := FromCode(c.code, c.console)
		if err != nil || src.Token != c.wantCode || src.ConsoleURL != c.wantURL || src.Via != ViaCodeEntry || src.ServerURL != "" {
			t.Errorf("%s: %+v %v", c.name, src, err)
		}
	}
	for _, c := range []struct{ name, code, console string }{
		{"empty", "", "console.example.com"},
		{"bare without console", "abc", ""},
		{"http console", "abc", "http://console.example.com"},
		{"pasted http", "http://console.example.com#abc", ""},
		{"nothing before #", "#abc", ""},
		{"nothing after #", "https://console.example.com#", ""},
		{"consoles differ", "https://console.example.com#abc", "other.example.com"},
		{"paths differ in case", "https://example.com/Tenants/Blue#abc", "https://EXAMPLE.COM/tenants/blue"},
		{"space in code", "ab c", "console.example.com"},
		{"credentials", "abc", "https://user:pw@console.example.com"},
	} {
		if src, err := FromCode(c.code, c.console); err == nil {
			t.Errorf("%s accepted: %+v", c.name, src)
		} else if c.code != "" && strings.Contains(err.Error(), "abc") {
			t.Errorf("%s: the error shows the code: %v", c.name, err)
		}
	}
}

// A typed code is an installer source: it never replaces a token from MSI
// properties, and Find reads it back with its console.
func TestWriteInstallerSource_CodeEntry(t *testing.T) {
	cfg := tempConfig(t)
	src, err := FromCode("https://console.example.com#typed", "")
	if err != nil {
		t.Fatal(err)
	}
	stubPlatform(t, Source{}, ErrNoToken)
	if _, err := WriteInstallerSource(cfg, src); err != nil {
		t.Fatal(err)
	}
	got, err := Find(cfg)
	if err != nil || got.Token != "typed" || got.Via != ViaCodeEntry || got.ConsoleURL != "https://console.example.com" {
		t.Errorf("find: %+v %v", got, err)
	}
	if _, err := WriteToken(cfg, "props", "https://api.example.com", "k", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteInstallerSource(cfg, src); !errors.Is(err, ErrAdminSourceExists) {
		t.Errorf("a typed code replaced properties: %v", err)
	}
}

// A package that can't be read is an error that doesn't name the file: its
// name may carry the code.
func TestFromInstaller_ErrorHidesPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SentinelGo-console.example.com_secret-1.msi")
	_, err := sourceFromTag(path)
	if err == nil || strings.Contains(err.Error(), "secret-1") {
		t.Errorf("sourceFromTag(missing) = %v, want an error without the file name", err)
	}
}
