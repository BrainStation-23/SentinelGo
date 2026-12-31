package software

// Parsers for the macOS software inventory: system_profiler, Spotlight and
// Homebrew. No OS suffix so they are tested on every platform;
// collect_darwin.go calls them.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// mdlsAttrs are the Spotlight attributes read for every application bundle, in
// the order mdls -raw prints them.
var mdlsAttrs = []string{
	"kMDItemLastUsedDate",
	"kMDItemDateAdded",
	"kMDItemPhysicalSize",
	"kMDItemCFBundleIdentifier",
}

// bundleMeta is the Spotlight metadata of one application bundle. Zero values
// mean the attribute was (null) or unparsable.
type bundleMeta struct {
	LastUsed  string // RFC 3339
	DateAdded string // RFC 3339
	Size      int64
	BundleID  string
}

// parseMdlsRaw parses `mdls -raw -name A -name B … path1 path2 …` output: one
// value per (path, attribute), path-major, "(null)" for a missing attribute.
// mdls(1) documents -raw values as NUL-separated; output without any NUL is
// split on newlines instead, which is safe because none of mdlsAttrs is
// multi-line. It returns false, adding nothing, when the value count does not
// match, since the values could then not be attributed to paths.
func parseMdlsRaw(output []byte, paths []string, result map[string]bundleMeta) bool {
	sep := "\x00"
	if !strings.Contains(string(output), sep) {
		sep = "\n"
	}
	values := strings.Split(string(output), sep)
	want := len(paths) * len(mdlsAttrs)
	if len(values) == want+1 && strings.TrimSpace(values[want]) == "" {
		values = values[:want]
	}
	if want == 0 || len(values) != want {
		return false
	}
	for i, p := range paths {
		v := values[i*len(mdlsAttrs) : (i+1)*len(mdlsAttrs)]
		var m bundleMeta
		m.LastUsed = parseMdlsDate(v[0])
		m.DateAdded = parseMdlsDate(v[1])
		if n, err := strconv.ParseInt(strings.TrimSpace(v[2]), 10, 64); err == nil && n > 0 {
			m.Size = n
		}
		if id := strings.TrimSpace(v[3]); id != "(null)" {
			m.BundleID = id
		}
		result[p] = m
	}
	return true
}

// parseMdlsDate parses an mdls date such as "2025-06-10 08:42:11 +0000" into
// RFC 3339, or "" for "(null)" and unparsable values.
func parseMdlsDate(val string) string {
	t, err := time.Parse("2006-01-02 15:04:05 -0700", strings.TrimSpace(val))
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// fillBundleIDsFromInfoPlist reads CFBundleIdentifier from Contents/Info.plist
// for every app that Spotlight gave no bundle ID: indexing is off for its
// volume (mdls prints "(null)"), or its mdls batch failed. run is
// runCollectCmd outside tests. An app whose plist can't be read keeps an
// empty BundleID; the scan doesn't fail.
func fillBundleIDsFromInfoPlist(applications []SoftwareInfo, run func(name string, args ...string) ([]byte, error)) {
	for i := range applications {
		app := &applications[i]
		if app.FilePath == "" || app.BundleID != "" {
			continue
		}
		plist := app.FilePath + "/Contents/Info.plist"
		out, err := run("plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-", plist)
		if err != nil {
			continue
		}
		app.BundleID = strings.TrimSpace(string(out))
	}
}

// applyBundleMeta copies Spotlight metadata onto the applications it belongs to.
func applyBundleMeta(applications []SoftwareInfo, meta map[string]bundleMeta) {
	for i := range applications {
		m, ok := meta[applications[i].FilePath]
		if !ok {
			continue
		}
		applications[i].LastOpened = m.LastUsed
		applications[i].InstallDate = m.DateAdded
		applications[i].SizeBytes = m.Size
		applications[i].BundleID = m.BundleID
	}
}

// brewMeta is the install metadata brew keeps for one formula or cask.
type brewMeta struct {
	Tap         string
	InstallDate string // RFC 3339
}

// parseHomebrewInfo parses `brew info --json=v2 --installed`. A formula's
// install time is on its installed keg; a cask's is installed_time. Both are
// Unix seconds.
func parseHomebrewInfo(output []byte) (formulae, casks map[string]brewMeta) {
	var info struct {
		Formulae []struct {
			Name      string `json:"name"`
			Tap       string `json:"tap"`
			Installed []struct {
				Time int64 `json:"time"`
			} `json:"installed"`
		} `json:"formulae"`
		Casks []struct {
			Token         string `json:"token"`
			Tap           string `json:"tap"`
			InstalledTime int64  `json:"installed_time"`
		} `json:"casks"`
	}
	if err := json.Unmarshal(output, &info); err != nil {
		return nil, nil
	}
	formulae = make(map[string]brewMeta, len(info.Formulae))
	for _, f := range info.Formulae {
		m := brewMeta{Tap: f.Tap}
		// The last keg is the most recently installed version.
		if n := len(f.Installed); n > 0 {
			m.InstallDate = unixToRFC3339(f.Installed[n-1].Time)
		}
		formulae[f.Name] = m
	}
	casks = make(map[string]brewMeta, len(info.Casks))
	for _, c := range info.Casks {
		casks[c.Token] = brewMeta{Tap: c.Tap, InstallDate: unixToRFC3339(c.InstalledTime)}
	}
	return formulae, casks
}

// applyHomebrewInfo copies brew metadata onto packages. The tap (e.g.
// homebrew/core) is reported as the publisher, as flatpak's origin is on Linux.
func applyHomebrewInfo(packages []SoftwareInfo, meta map[string]brewMeta) {
	for i := range packages {
		m, ok := meta[packages[i].Name]
		if !ok {
			continue
		}
		packages[i].Publisher = m.Tap
		packages[i].InstallDate = m.InstallDate
	}
}

func unixToRFC3339(sec int64) string {
	if sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}

type systemProfilerOutput struct {
	SPApplicationsDataType []struct {
		Name         string   `json:"_name"`
		Version      string   `json:"version"`
		Path         string   `json:"path"`
		ObtainedFrom string   `json:"obtained_from"`
		LastModified string   `json:"lastModified"`
		ArchKind     string   `json:"arch_kind"`
		SignedBy     []string `json:"signed_by"`
	} `json:"SPApplicationsDataType"`
}

// macPublisher derives an app's publisher from its code-signing chain. Apple's
// own apps are signed "Software Signing"; Developer ID apps carry the developer
// name in their leaf certificate, "Developer ID Application: Name (TEAMID)".
// Mac App Store apps are re-signed by Apple, so their developer is not
// available here and the publisher is left out.
func macPublisher(obtainedFrom string, signedBy []string) string {
	if obtainedFrom == "apple" {
		return "Apple Inc."
	}
	if len(signedBy) == 0 {
		return ""
	}
	leaf := strings.TrimSpace(signedBy[0])
	if leaf == "Software Signing" {
		return "Apple Inc."
	}
	name, ok := strings.CutPrefix(leaf, "Developer ID Application:")
	if !ok {
		return ""
	}
	name = strings.TrimSpace(name)
	if i := strings.LastIndex(name, " ("); i > 0 && strings.HasSuffix(name, ")") {
		name = name[:i]
	}
	return strings.TrimSpace(name)
}

// parseSystemProfilerApps parses system_profiler JSON into applications. It
// returns false when the output is not valid JSON (a failed query), which the
// caller treats as "source not scanned" so the catalog is preserved rather than
// reconciled against an empty result.
func parseSystemProfilerApps(output []byte, applications *[]SoftwareInfo) bool {
	var spOut systemProfilerOutput
	if err := json.Unmarshal(output, &spOut); err != nil {
		return false
	}
	for _, app := range spOut.SPApplicationsDataType {
		if app.Name == "" {
			continue
		}
		source := sourceApplications
		appStoreApp := ""
		if app.ObtainedFrom == "mac_app_store" {
			source = sourceAppStore
			appStoreApp = "true"
		}
		firstSeen := time.Now().UTC().Format(time.RFC3339)
		if app.LastModified != "" {
			firstSeen = app.LastModified
		}
		*applications = append(*applications, SoftwareInfo{
			Name:             app.Name,
			DisplayName:      app.Name,
			InstalledVersion: app.Version,
			FilePath:         app.Path,
			AppStoreApp:      appStoreApp,
			Source:           source,
			Type:             source,
			FirstSeenAt:      firstSeen,
			Publisher:        macPublisher(app.ObtainedFrom, app.SignedBy),
			Architecture:     normalizeArch(app.ArchKind),
		})
	}
	return true
}

func parseHomebrewPackages(output []byte, packages *[]SoftwareInfo, source string) {
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		*packages = append(*packages, SoftwareInfo{
			Name:             parts[0],
			InstalledVersion: parts[1],
			SoftwarePackage:  parts[0],
			Source:           source,
			Type:             source,
		})
	}
}
