package software

import (
	"context"
	"fmt"
	"log"
	"os/exec"

	"sentinelgo/internal/binpath"
)

const mdlsBatchSize = 200

// runCollectCmd runs an enumeration command under collectCmdTimeout so a hung tool
// (e.g. a stalled system_profiler) errors out instead of blocking the sync goroutine.
// The tool must be at one of its known paths (binpath.Lookup): PATH is never
// searched, so a brew installed outside Homebrew's standard prefixes is skipped
// rather than letting a substituted binary run with the agent's privileges.
// A variable so tests can stub the commands.
var runCollectCmd = func(name string, args ...string) ([]byte, error) {
	path, ok := binpath.Lookup(name)
	if !ok {
		return nil, fmt.Errorf("%s not found at a known path", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), collectCmdTimeout)
	defer cancel()
	// #nosec G204 - binpath.Lookup returns a fixed, verified absolute path; not attacker input
	return exec.CommandContext(ctx, path, args...).Output()
}

// batchMdlsMetadata queries Spotlight metadata for a set of app paths. Returns
// a map of path → metadata; paths whose batch failed are omitted.
func batchMdlsMetadata(paths []string) map[string]bundleMeta {
	result := make(map[string]bundleMeta, len(paths))
	for i := 0; i < len(paths); i += mdlsBatchSize {
		end := i + mdlsBatchSize
		if end > len(paths) {
			end = len(paths)
		}
		batch := paths[i:end]
		args := []string{"-raw"}
		for _, a := range mdlsAttrs {
			args = append(args, "-name", a)
		}
		args = append(args, batch...)
		out, err := runCollectCmd("mdls", args...)
		if err != nil {
			log.Printf("software: mdls batch failed: %v", err)
			continue
		}
		if !parseMdlsRaw(out, batch, result) {
			log.Printf("software: mdls batch returned an unexpected number of values; skipped")
		}
	}
	return result
}

// platformSoftware collects currently installed software on macOS. It returns
// the aggregated list and whether the scan was complete (system_profiler — the
// bulk source — succeeded). brew is per-user and not fully captured when running
// as root (known limitation).
func (s *SoftwareService) platformSoftware() ([]SoftwareInfo, bool) {
	var sw []SoftwareInfo

	apps, appsOK := s.getMacApplications()
	sw = append(sw, apps...)
	brew, _ := s.getHomebrewPackages()
	cask, _ := s.getHomebrewCaskPackages()
	if len(brew)+len(cask) > 0 {
		formulae, casks := getHomebrewInfo()
		applyHomebrewInfo(brew, formulae)
		applyHomebrewInfo(cask, casks)
	}
	sw = append(sw, brew...)
	sw = append(sw, cask...)

	extStart := len(sw)
	s.appendExtensions(&sw)
	extCount := len(sw) - extStart

	log.Printf("[software] collected: apps=%d brew=%d cask=%d extensions=%d total=%d (complete=%v)",
		len(apps), len(brew), len(cask), extCount, len(sw), appsOK)
	return sw, appsOK
}

func (s *SoftwareService) getMacApplications() ([]SoftwareInfo, bool) {
	output, err := runCollectCmd("system_profiler", "SPApplicationsDataType", "-json")
	if err != nil {
		log.Printf("software: system_profiler SPApplicationsDataType failed: %v", err)
		return nil, false
	}
	var applications []SoftwareInfo
	if !parseSystemProfilerApps(output, &applications) {
		return nil, false
	}

	// Collect paths to batch-query Spotlight metadata.
	paths := make([]string, 0, len(applications))
	for _, app := range applications {
		if app.FilePath != "" {
			paths = append(paths, app.FilePath)
		}
	}
	if len(paths) > 0 {
		applyBundleMeta(applications, batchMdlsMetadata(paths))
	}
	fillBundleIDsFromInfoPlist(applications, runCollectCmd)

	return applications, true
}

func (s *SoftwareService) getHomebrewPackages() ([]SoftwareInfo, bool) {
	output, err := runCollectCmd("brew", "list", "--versions")
	if err != nil {
		log.Printf("software: brew list --versions failed: %v", err)
		return nil, false
	}
	var packages []SoftwareInfo
	parseHomebrewPackages(output, &packages, sourceHomebrew)
	return packages, true
}

func (s *SoftwareService) getHomebrewCaskPackages() ([]SoftwareInfo, bool) {
	output, err := runCollectCmd("brew", "list", "--cask", "--versions")
	if err != nil {
		log.Printf("software: brew list --cask --versions failed: %v", err)
		return nil, false
	}
	var packages []SoftwareInfo
	parseHomebrewPackages(output, &packages, sourceHomebrewCask)
	return packages, true
}

// getHomebrewInfo returns install metadata for every installed formula and
// cask, keyed by name / token. Best-effort: on failure both maps are nil and
// the packages are reported without it.
func getHomebrewInfo() (formulae, casks map[string]brewMeta) {
	output, err := runCollectCmd("brew", "info", "--json=v2", "--installed")
	if err != nil {
		log.Printf("software: brew info --json=v2 --installed failed: %v", err)
		return nil, nil
	}
	return parseHomebrewInfo(output)
}

// chromeExtDirGlobs returns Chrome extension directory glob patterns on macOS.
func chromeExtDirGlobs(home string) []string {
	return browserExtDirs(home,
		"Library/Application Support/Google/Chrome/Default/Extensions",
		"Library/Application Support/Google/Chrome/Profile */Extensions")
}

// edgeExtDirGlobs returns Edge extension directory glob patterns on macOS.
func edgeExtDirGlobs(home string) []string {
	return browserExtDirs(home,
		"Library/Application Support/Microsoft Edge/Default/Extensions",
		"Library/Application Support/Microsoft Edge/Profile */Extensions")
}

// braveExtDirGlobs returns Brave extension directory glob patterns on macOS.
func braveExtDirGlobs(home string) []string {
	return browserExtDirs(home,
		"Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions",
		"Library/Application Support/BraveSoftware/Brave-Browser/Profile */Extensions")
}

// firefoxProfileGlobs returns Firefox profile directory glob patterns on macOS.
func firefoxProfileGlobs(home string) []string {
	return browserExtDirs(home, "Library/Application Support/Firefox/Profiles/*")
}

// otherChromiumBrowsers are the Chromium-based browsers besides Chrome, Edge
// and Brave, with their user data directories.
func otherChromiumBrowsers() []browserDirs {
	return []browserDirs{
		{sourceChromiumExt, []string{"Library/Application Support/Chromium"}},
		{sourceVivaldiExt, []string{"Library/Application Support/Vivaldi"}},
		{sourceArcExt, []string{"Library/Application Support/Arc/User Data"}},
		{sourceCometExt, []string{"Library/Application Support/Comet"}},
	}
}

// otherFirefoxBrowsers are the Firefox-based browsers besides Firefox, with
// their profile globs.
func otherFirefoxBrowsers() []browserDirs {
	return []browserDirs{
		{sourceLibreWolfExt, []string{"Library/Application Support/librewolf/Profiles/*"}},
		{sourceWaterfoxExt, []string{"Library/Application Support/Waterfox/Profiles/*"}},
	}
}
