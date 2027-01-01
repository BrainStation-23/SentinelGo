package system

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// stubHostRoot points the system file reads at an empty folder.
func stubHostRoot(t *testing.T) string {
	t.Helper()
	orig := hostRoot
	hostRoot = t.TempDir()
	t.Cleanup(func() { hostRoot = orig })
	return hostRoot
}

func writeHostFile(t *testing.T, path string, content []byte) {
	t.Helper()
	full := filepath.Join(hostRoot, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func linkLocaltime(t *testing.T, target string) {
	t.Helper()
	link := filepath.Join(hostRoot, "etc", "localtime")
	if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func requireZoneData(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows reads the zone with Get-TimeZone on each collection")
	}
	if _, err := time.LoadLocation("Asia/Dhaka"); err != nil {
		t.Skip("no time zone database on this machine")
	}
}

// A changed time zone shows in the next collection without a restart (#728).
func TestOSInfoBase_TimeZoneChanges(t *testing.T) {
	requireZoneData(t)
	stubHostRoot(t)
	linkLocaltime(t, "/usr/share/zoneinfo/Asia/Dhaka")
	first := osInfoBase()
	linkLocaltime(t, "../usr/share/zoneinfo/Asia/Tokyo")
	second := osInfoBase()
	if first.OSTimeZone != "+06" || first.OSTimeZoneOffsetMinutes != 360 {
		t.Errorf("first = %q %d, want +06 360", first.OSTimeZone, first.OSTimeZoneOffsetMinutes)
	}
	if second.OSTimeZone != "JST" || second.OSTimeZoneOffsetMinutes != 540 {
		t.Errorf("second = %q %d, want JST 540", second.OSTimeZone, second.OSTimeZoneOffsetMinutes)
	}
}

func TestHostZone_Sources(t *testing.T) {
	requireZoneData(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	stubHostRoot(t)
	localName, localOffset := now.Local().Zone()
	if name, off := hostZone(now); name != localName || off != localOffset {
		t.Errorf("nothing to read: got %s %d, want time.Local's %s %d", name, off, localName, localOffset)
	}

	writeHostFile(t, "/etc/timezone", []byte("Asia/Tokyo\n"))
	if name, off := hostZone(now); name != "JST" || off != 9*3600 {
		t.Errorf("/etc/timezone: got %s %d", name, off)
	}
	writeHostFile(t, "/etc/timezone", []byte("No/Such_Zone\n"))
	if name, _ := hostZone(now); name != localName {
		t.Errorf("unknown name: got %s, want %s", name, localName)
	}

	// /etc/localtime as a copy of the zone file wins over /etc/timezone.
	for _, dir := range []string{"/usr/share/zoneinfo", "/var/db/timezone/zoneinfo"} {
		if data, err := os.ReadFile(filepath.Join(dir, "Europe/Paris")); err == nil {
			writeHostFile(t, "/etc/localtime", data)
			if name, off := hostZone(now); name != "CEST" || off != 2*3600 {
				t.Errorf("copied zone file: got %s %d, want CEST", name, off)
			}
			break
		}
	}
}

func TestZoneNameFromPath(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/share/zoneinfo/Asia/Dhaka":          "Asia/Dhaka",
		"/var/db/timezone/zoneinfo/Europe/London": "Europe/London",
		"../usr/share/zoneinfo/posix/UTC":         "UTC",
		"/etc/other":                              "",
		"":                                        "",
	} {
		if got := zoneNameFromPath(in); got != want {
			t.Errorf("zoneNameFromPath(%q) = %q, want %q", in, got, want)
		}
	}
}
