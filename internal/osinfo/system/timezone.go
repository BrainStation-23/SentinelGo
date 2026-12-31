package system

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

// Test seams: runCommand runs the OS tools, and hostRoot is prefixed to the
// system files read ("" in production).
var (
	runCommand = shared.RunCommand
	hostRoot   = ""
)

// hostZone returns the host's current time zone abbreviation and UTC offset
// in seconds. Go loads time.Local once, when the process starts, so on Linux
// and macOS the zone is read again each time (#728). On Windows the OS
// information query replaces this value on every collection.
func hostZone(now time.Time) (name string, offsetSecs int) {
	if runtime.GOOS != "windows" {
		if loc := hostLocation(); loc != nil {
			return now.In(loc).Zone()
		}
	}
	return now.Local().Zone()
}

// hostLocation reads the system time zone: the zone /etc/localtime links to,
// the zone data in it when it is a copy (or the zone isn't in Go's
// database), or the name in /etc/timezone. nil when there is none.
func hostLocation() *time.Location {
	localtime := hostRoot + "/etc/localtime"
	if target, err := os.Readlink(localtime); err == nil {
		if loc := loadZone(zoneNameFromPath(target)); loc != nil {
			return loc
		}
	}
	if data, err := os.ReadFile(localtime); err == nil { // #nosec G304 -- fixed system path
		if loc, err := time.LoadLocationFromTZData("Local", data); err == nil {
			return loc
		}
	}
	if name, err := shared.ReadFileContent(hostRoot + "/etc/timezone"); err == nil {
		return loadZone(strings.TrimSpace(name))
	}
	return nil
}

// zoneNameFromPath returns the zone name in a zoneinfo path, e.g.
// "Asia/Dhaka" from /usr/share/zoneinfo/Asia/Dhaka or
// /var/db/timezone/zoneinfo/Asia/Dhaka, or "".
func zoneNameFromPath(path string) string {
	_, name, ok := strings.Cut(filepath.ToSlash(path), "zoneinfo/")
	if !ok {
		return ""
	}
	return strings.TrimPrefix(name, "posix/")
}

func loadZone(name string) *time.Location {
	// LoadLocation takes "" as UTC and "Local" as time.Local.
	if name == "" || name == "Local" {
		return nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil
	}
	return loc
}
