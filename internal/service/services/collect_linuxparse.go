package services

// systemctl output parsers. No OS suffix so they are tested on every platform;
// collect_linux.go calls them.

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"sentinelgo/internal/models"
)

// serviceUnitSuffix is the systemd unit-name suffix this collector filters on.
const serviceUnitSuffix = ".service"

// unitDetails is what `systemctl show` says about a loaded unit (#733).
type unitDetails struct {
	executable string
	pid        int
	user       string
}

// execStartPath takes the program from an ExecStart value:
// "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no ; … }".
// The arguments aren't sent: they can hold credentials.
var execStartPath = regexp.MustCompile(`^\{ path=(.+?) ; argv\[\]=`)

// parseSystemdShow parses `systemctl show` output: one block of Key=value
// lines per unit, separated by blank lines. The result has every name of each
// loaded unit, so aliases resolve too.
func parseSystemdShow(output []byte) map[string]unitDetails {
	details := map[string]unitDetails{}
	for _, block := range strings.Split(strings.ReplaceAll(string(output), "\r\n", "\n"), "\n\n") {
		props := systemdProps(block)
		if props["LoadState"] != "loaded" {
			continue
		}
		d := newUnitDetails(props)
		for _, name := range strings.Fields(props["Names"]) {
			details[name] = d
		}
	}
	return details
}

// systemdProps reads the Key=value lines of one unit, keeping the first of
// several values (ExecStart).
func systemdProps(block string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(block, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, seen := props[key]; ok && !seen {
			props[key] = value
		}
	}
	return props
}

func newUnitDetails(props map[string]string) unitDetails {
	var d unitDetails
	if m := execStartPath.FindStringSubmatch(props["ExecStart"]); m != nil {
		d.executable = m[1]
	}
	if pid, err := strconv.Atoi(props["MainPID"]); err == nil && pid > 0 {
		d.pid = pid
	}
	d.user = props["User"]
	if _, read := props["User"]; read && d.user == "" && props["DynamicUser"] != "yes" {
		d.user = "root" // systemd's default for a system service
	}
	return d
}

// parseSystemdUnits parses the `--no-legend` output of systemctl list-units.
// Format per line (space-separated, variable columns):
//
//	[●|○|…] <unit>  <load>  <active>  <sub>  <description…>
//
// The leading status glyph is optional. Description runs to end of line.
func parseSystemdUnits(output []byte, units map[string]models.ServiceInfo) {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, line := range strings.Split(string(output), "\n") {
		// Strip ANSI escape codes and leading/trailing space.
		line = strings.TrimSpace(stripANSI(line))
		if line == "" {
			break // blank line signals the end of the unit list
		}

		// Strip leading status glyph (●, ○, or similar Unicode).
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		// The first field may be a non-ASCII bullet; if so, discard it.
		idx := 0
		if !strings.HasSuffix(fields[0], serviceUnitSuffix) {
			idx = 1
		}
		if idx >= len(fields) || !strings.HasSuffix(fields[idx], serviceUnitSuffix) {
			continue
		}

		unitName := fields[idx]
		if len(fields) <= idx+3 {
			continue
		}
		// load=fields[idx+1], active=fields[idx+2], sub=fields[idx+3]
		active := fields[idx+2]
		sub := fields[idx+3]

		description := ""
		if len(fields) > idx+4 {
			description = strings.Join(fields[idx+4:], " ")
		}

		units[unitName] = models.ServiceInfo{
			Name:        unitName,
			DisplayName: unitName,
			Status:      systemdStatus(active, sub),
			Description: description,
			Source:      "systemd",
			FirstSeenAt: now,
			UpdatedAt:   now,
		}
	}
}

// parseSystemdUnitFiles parses the `--no-legend` output of systemctl list-unit-files.
// Format: <unit-file>  <state>  [vendor-preset]
func parseSystemdUnitFiles(output []byte) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], serviceUnitSuffix) {
			continue
		}
		result[fields[0]] = normalizeSystemdState(fields[1])
	}
	return result
}

func systemdStatus(active, sub string) string {
	switch active {
	case "active":
		if sub == "running" {
			return "running"
		}
		return "active"
	case "failed":
		return "failed"
	case "inactive":
		return "stopped"
	default:
		return strings.ToLower(active)
	}
}

func normalizeSystemdState(state string) string {
	switch state {
	case "enabled", "enabled-runtime":
		return "automatic"
	case "disabled":
		return "disabled"
	case "static":
		return "static"
	case "masked", "masked-runtime":
		return "masked"
	case "indirect":
		return "indirect"
	default:
		if state == "" {
			return "unknown"
		}
		return state
	}
}

// stripANSI removes ANSI escape sequences (color codes) from systemctl output.
func stripANSI(s string) string {
	out := strings.Builder{}
	inEscape := false
	for _, r := range s {
		switch {
		case inEscape && r == 'm':
			inEscape = false
		case inEscape:
			// inside escape sequence — skip
		case r == '\x1b':
			inEscape = true
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
