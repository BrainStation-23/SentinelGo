package services

// launchctl and launchd plist parsers. No OS suffix so they are tested on
// every platform; collect_darwin.go calls them.

import (
	"bytes"
	"strconv"
	"strings"
	"time"

	"sentinelgo/internal/models"
	"sentinelgo/internal/osinfo/shared"
)

// parseLaunchdPlists parses the output of `plutil -convert xml1 -o -` for
// several files (one XML document after another) into label → program. A
// document that isn't a launchd job or doesn't decode is skipped.
//
// Only the program is taken, not its arguments: they can hold credentials.
func parseLaunchdPlists(output []byte, programs map[string]string) {
	marker := []byte("<?xml")
	for _, doc := range bytes.Split(output, marker)[1:] {
		v, err := shared.DecodePlistXML(append(bytes.Clone(marker), doc...))
		if err != nil {
			continue
		}
		job, _ := v.(map[string]any)
		label, _ := job["Label"].(string)
		program, _ := job["Program"].(string)
		if args, _ := job["ProgramArguments"].([]any); program == "" && len(args) > 0 {
			program, _ = args[0].(string)
		}
		if label != "" && program != "" {
			programs[label] = program
		}
	}
}

// parseLaunchctlList parses `launchctl list` output.
// Format: PID\tStatus\tLabel (tab-separated, first line is header).
//
// PID is "-" when the job is not running; Status is the last exit code ("-" when
// running). A PID that is not "-" means the service is currently running.
func parseLaunchctlList(output []byte) []models.ServiceInfo {
	now := time.Now().UTC().Format(time.RFC3339)
	var svcs []models.ServiceInfo

	for i, line := range strings.Split(string(output), "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue // skip header and blank lines
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		pidStr := strings.TrimSpace(parts[0])
		statusStr := strings.TrimSpace(parts[1])
		label := strings.TrimSpace(parts[2])
		if label == "" {
			continue
		}

		pid := 0
		if pidStr != "-" {
			if v, err := strconv.Atoi(pidStr); err == nil {
				pid = v
			}
		}

		status := darwinStatus(pidStr, statusStr)
		startType := inferDarwinStartType(label)

		svcs = append(svcs, models.ServiceInfo{
			Name:        label,
			DisplayName: label,
			Status:      status,
			StartType:   startType,
			Source:      "launchd",
			PID:         pid,
			FirstSeenAt: now,
			UpdatedAt:   now,
		})
	}
	return svcs
}

// darwinStatus maps launchctl PID/Status columns to a canonical status string.
func darwinStatus(pidStr, statusStr string) string {
	if pidStr != "-" {
		return "running"
	}
	// Service is not running. A non-zero, non-"-" status code means it failed.
	if statusStr != "0" && statusStr != "-" {
		return "failed"
	}
	return "stopped"
}

// inferDarwinStartType infers a start type from the launchd label convention.
// Apple system labels follow the com.apple.* namespace; third-party labels are
// treated as on-demand. This is a best-effort heuristic for the first iteration.
func inferDarwinStartType(label string) string {
	switch {
	case strings.HasPrefix(label, "com.apple.") || strings.HasPrefix(label, "com.Apple."):
		return "system"
	default:
		return "unknown"
	}
}
