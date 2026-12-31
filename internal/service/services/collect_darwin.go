package services

import (
	"log"
	"path/filepath"
	"slices"

	"sentinelgo/internal/models"
)

// launchdPlistGlobs are the job definitions of the system domain, which the
// agent (root) lists; agents are included for a run as a signed-in user. An
// administrator's directory comes after Apple's.
var launchdPlistGlobs = []string{
	"/System/Library/LaunchDaemons/*.plist",
	"/System/Library/LaunchAgents/*.plist",
	"/Library/LaunchDaemons/*.plist",
	"/Library/LaunchAgents/*.plist",
}

// plistBatch is how many plists one plutil run converts.
const plistBatch = 200

// platformServices collects launchd services on macOS via launchctl list.
func (s *ServicesService) platformServices() []models.ServiceInfo {
	items, ok := s.getLaunchdServices()
	if !ok {
		return nil
	}
	programs := launchdPrograms()
	for i := range items {
		items[i].ExecutablePath = programs[items[i].Name]
	}
	return items
}

// getLaunchdServices runs `launchctl list` and parses the output.
func (s *ServicesService) getLaunchdServices() ([]models.ServiceInfo, bool) {
	output, err := runCollectCmd("launchctl", "list")
	if err != nil {
		log.Printf("services: launchctl list failed: %v", err)
		return nil, false
	}
	return parseLaunchctlList(output), true
}

// launchdPrograms maps launchd labels to the program their plist runs (#733).
// Jobs without a plist (apps, SMAppService helpers inside a bundle) have none.
func launchdPrograms() map[string]string {
	programs := map[string]string{}
	for _, pattern := range launchdPlistGlobs {
		files, _ := filepath.Glob(pattern)
		for batch := range slices.Chunk(files, plistBatch) {
			args := append([]string{"-convert", "xml1", "-o", "-", "--"}, batch...)
			output, err := runCollectCmd("plutil", args...)
			if err != nil {
				// One unreadable file fails the run; the others are printed.
				log.Printf("services: plutil on %s: %v", filepath.Dir(pattern), err)
			}
			parseLaunchdPlists(output, programs)
		}
	}
	return programs
}
