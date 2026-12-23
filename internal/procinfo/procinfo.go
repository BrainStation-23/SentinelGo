// Package procinfo finds the running SentinelGo agent for `sentinelgo -stop`
// and `-status`.
//
// Those commands usually run as root or Administrator, so nothing here may
// trust what another user can put in the process list (#580). A process is
// the agent only when its executable, as the kernel reports it (not its
// command line), is an installed agent binary, and on Linux and macOS when it
// runs as root. The version of another process comes from the installed
// binary at a fixed path, never from a path read out of process data.
package procinfo

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"sentinelgo/internal/config"
	"sentinelgo/internal/macbundle"
)

// versionFlag is the flag that makes a SentinelGo binary print its version.
const versionFlag = "-version"

// unknownVersion is reported when a process's version can't be learned.
const unknownVersion = "unknown"

// versionTimeout bounds `<installed binary> -version`.
const versionTimeout = 5 * time.Second

// ProcessInfo describes one running SentinelGo agent process.
type ProcessInfo struct {
	PID     int
	Version string
	Exe     string // the executable path the kernel reports
	Status  string
}

// GetCheckpointPath returns the path for checkpoint storage
func GetCheckpointPath() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(filepath.Dir(config.WindowsConfigPath), "audit_checkpoint.json")
	case "linux", "darwin":
		return "/opt/sentinelgo/.sentinelgo/audit_checkpoint.json"
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return "/tmp/sentinelgo_audit_checkpoint.json"
		}
		return fmt.Sprintf("%s/.sentinelgo/audit_checkpoint.json", home)
	}
}

// InstallPaths returns where the installers put the agent binary on this OS.
// Each directory is writable only by root, SYSTEM or Administrators.
func InstallPaths() []string {
	switch runtime.GOOS {
	case "windows":
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		// Not C:\SentinelGo\sentinelgo.exe, where install.bat put the agent
		// before #636: nothing keeps that folder admin-only any more (a fresh
		// install never creates it and the migration removes it), so any user
		// can plant a binary there, and -status would run it elevated. An old
		// agent still running from there is found as this binary when it is
		// the one run, and moves to Program Files when it's reinstalled.
		return []string{filepath.Join(pf, "SentinelGo", "sentinelgo.exe")} // MSI, install.bat
	case "darwin":
		// The full build's bundle (#693), then the bare binary.
		return []string{macbundle.BundleBinary, macbundle.LegacyBinary}
	case "linux":
		return []string{macbundle.LegacyBinary}
	default:
		return nil
	}
}

// candidate is one entry of the process list, reduced to what the checks need.
type candidate struct {
	pid     int
	exe     string // as the kernel reports it; "" when it couldn't be read
	ownerOK bool   // runs as root (Linux, macOS); always true on Windows
}

// Seams for tests.
var (
	listCandidates = listSystemCandidates
	installPaths   = InstallPaths
	selfExe        = os.Executable
	runVersion     = runInstalledVersion
)

// FindProcesses returns the running SentinelGo agent processes, other than
// this one. It never runs a binary named by process data.
func FindProcesses() ([]ProcessInfo, error) {
	cands, err := listCandidates()
	if err != nil {
		return nil, err
	}
	self, _ := selfExe()
	return selectAgents(cands, installPaths(), self, os.Getpid()), nil
}

// selectAgents keeps the candidates whose executable is an installed agent
// binary or this binary, and whose owner passed the check, and fills in each
// one's version.
func selectAgents(cands []candidate, installed []string, self string, selfPID int) []ProcessInfo {
	var out []ProcessInfo
	versions := map[string]string{}
	for _, c := range cands {
		if c.pid == selfPID || c.pid <= 0 || !c.ownerOK || c.exe == "" {
			continue
		}
		exe := normalizeExe(c.exe)
		var version string
		switch {
		case self != "" && samePath(exe, self):
			version = currentVersion()
		case matchInstalled(exe, installed) != "":
			path := matchInstalled(exe, installed)
			v, ok := versions[path]
			if !ok {
				v = runVersion(path)
				versions[path] = v
			}
			version = v
		default:
			continue
		}
		out = append(out, ProcessInfo{PID: c.pid, Version: version, Exe: exe, Status: "Running"})
	}
	return out
}

// normalizeExe cleans an executable path. On Linux, /proc/<pid>/exe gets a
// " (deleted)" suffix once the self-updater has replaced the file, and the
// old agent is still the agent.
func normalizeExe(exe string) string {
	if runtime.GOOS == "linux" {
		exe = strings.TrimSuffix(exe, " (deleted)")
	}
	return filepath.Clean(exe)
}

// matchInstalled returns the entry of installed that exe is, or "".
func matchInstalled(exe string, installed []string) string {
	for _, p := range installed {
		if samePath(exe, p) {
			return p
		}
	}
	return ""
}

// samePath reports whether exe, as the kernel reports it, is the file at
// known, ignoring case on Windows. known is a fixed path (an install path or
// os.Executable), never process data, so it's also compared with its
// symlinks resolved: the kernel reports the resolved path (macOS gives
// /private/var/... for /var/...).
func samePath(exe, known string) bool {
	exe = filepath.Clean(exe)
	if equalPath(exe, known) {
		return true
	}
	resolved, err := filepath.EvalSymlinks(known)
	return err == nil && equalPath(exe, resolved)
}

func equalPath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func currentVersion() string {
	if config.Version == "" {
		return unknownVersion
	}
	return config.Version
}

// runInstalledVersion runs `<path> -version`. path is always an entry of
// InstallPaths, a fixed location only an administrator can write, never a
// path taken from the process list.
func runInstalledVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	// #nosec G204 -- path is a fixed install location from InstallPaths, not process data
	output, err := exec.CommandContext(ctx, path, versionFlag).Output()
	if err != nil {
		return unknownVersion
	}
	if version := extractVersionFromOutput(string(output)); version != "" {
		return version
	}
	return unknownVersion
}

// extractVersionFromOutput scans `<binary> -version` output for the first
// "...version <value>" token pair and returns <value>, or "" if none found.
func extractVersionFromOutput(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, "version") {
			continue
		}
		lineParts := strings.Fields(line)
		for i, part := range lineParts {
			if strings.Contains(part, "version") && i+1 < len(lineParts) {
				return strings.Trim(lineParts[i+1], ",")
			}
		}
	}
	return ""
}

// listSystemCandidates reads the process table through gopsutil: the
// executable comes from /proc/<pid>/exe (Linux), proc_pidpath (macOS) or
// QueryFullProcessImageNameW (Windows), none of which a process can set for
// itself. Processes whose executable can't be read are left out.
func listSystemCandidates() ([]candidate, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	out := make([]candidate, 0, 8)
	for _, p := range procs {
		exe, err := p.Exe()
		if err != nil || exe == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(filepath.Base(exe)), "sentinelgo") {
			continue // cheap pre-filter; the real check is selectAgents
		}
		out = append(out, candidate{pid: int(p.Pid), exe: exe, ownerOK: ownerAllowed(p)})
	}
	return out, nil
}
