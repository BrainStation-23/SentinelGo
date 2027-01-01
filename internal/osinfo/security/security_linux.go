package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// Test seams: production always runs the real commands against the real
// root filesystem (securityHostRoot is prefixed to every absolute path, so ""
// leaves them unchanged); tests swap these for fixture output and a
// t.TempDir() tree.
var (
	securityRunCommand       = shared.RunCommand
	securityRunCommandOutput = shared.RunCommandOutput
	securityLookupBinary     = shared.LookupBinary
	securityHostRoot         = ""
)

// crowdStrikeFalconService and crowdStrikeFalconName identify CrowdStrike
// Falcon, which appears in both the AV-service and EDR-detection tables below.
const (
	crowdStrikeFalconService = "falcon-sensor"
	crowdStrikeFalconName    = "CrowdStrike Falcon"
)

// knownAVServices lists systemd service names for common endpoint-protection products.
var knownAVServices = []struct {
	service string
	name    string
}{
	{"clamav-daemon", "ClamAV"},
	{"clamd", "ClamAV"},
	// Fedora, RHEL and EPEL ship ClamAV as the templated clamd@.service,
	// run as clamd@scan (#652).
	{"clamd@scan", "ClamAV"},
	{crowdStrikeFalconService, crowdStrikeFalconName},
	{"falcond", crowdStrikeFalconName},
	{"cbsensor", "Carbon Black"},
	{"ds_agent", "Trend Micro Deep Security"},
	{"sophos-spl", "Sophos"},
	{"sav-protect", "Sophos AV"},
	{"symantec_antivirus", "Symantec Antivirus"},
	{"eset-daemon", "ESET"},
}

// collectSecurity runs its checks at the same time and times each one
// (#682, as #680 did on Windows), then derives the summaries from their
// results. Each check writes only its own variables. The pending security
// patch count (apt-check, apt-get or yum, which may ask the repositories)
// is a check of its own so its time shows in -debug-dump. The firewall
// verdict needs the profiles and the listening ports, so it runs after.
func collectSecurity() shared.SecurityInfo {
	var (
		firewall       linuxFirewall
		avProducts     []shared.AntivirusProduct
		avProtection   shared.AntivirusProtectionInfo
		coreIsolation  shared.CoreIsolationInfo
		secureBoot     string
		ports          []shared.ListeningPort
		usb            string
		edrXdr         shared.EDRXDRDetectionInfo
		devEnc         shared.DeviceEncryptionInfo
		hwSec          shared.HardwareSecurityInfo
		ssh            sshSettings
		pendingPatches *int
		comp           linuxCompliance
	)
	runChecks(append([]check{
		{"pending_security_patches", func() { pendingPatches = pendingSecurityPatchCount() }},
		{"device_encryption", func() { devEnc = collectDeviceEncryption() }},
		{"hardware_security", func() { hwSec = collectHardwareSecurity() }},
		{"ssh_config", func() { ssh = collectSSHConfig() }},
		{"firewall_profiles", func() { firewall = linuxFirewallWithRules() }},
		{"antivirus", func() {
			avProducts = collectAV()
			avProtection = buildAVProtection(avProducts)
		}},
		{"core_isolation", func() { coreIsolation = collectCoreIsolation() }},
		{"secure_boot", func() { secureBoot = collectSecureBoot() }},
		{"listening_ports", func() { ports = collectListeningPorts() }},
		{"usb_storage", func() { usb = collectUSBMassStorage() }},
		{"edr", func() { edrXdr = collectEDRInfo() }},
	}, comp.checks()...)...)

	fwSec, fwEnabled := firewall.report()

	kernelHard := shared.KernelHardeningInfo{
		MemoryIntegrityEnabled: false,
		VBSEnabled:             false,
		SELinuxMode:            coreIsolation.SELinuxMode,
		AppArmorEnabled:        coreIsolation.AppArmorEnabled,
		KernelLockdown:         coreIsolation.KernelLockdown,
		USBMassStorageEnabled:  usb,
	}
	idAccess := identityAccessControl(ssh, pendingPatches)
	ports = firewall.rules.withPublished(ports)
	fwCheck := linuxFirewallCheck(firewall, ports)
	netExposure := collectNetworkExposure(ports, ssh, fwCheck)

	posture := generatePostureSummary(fwSec, avProtection, edrXdr, devEnc, hwSec, idAccess, netExposure)

	info := shared.SecurityInfo{
		AntivirusProducts:     avProducts,
		FirewallEnabled:       fwEnabled,
		FirewallProfiles:      firewall.profiles,
		CoreIsolation:         coreIsolation,
		SecureBootEnabled:     secureBoot,
		ListeningPorts:        uploadedListeningPorts(withExposure(ports, fwCheck)),
		USBMassStorageEnabled: usb,

		FirewallSecurity:      fwSec,
		AntivirusProtection:   avProtection,
		EDRXDRDetection:       edrXdr,
		KernelHardening:       kernelHard,
		DeviceEncryption:      devEnc,
		HardwareSecurity:      hwSec,
		IdentityAccessControl: idAccess,
		NetworkExposureAccess: netExposure,
		PostureSummary:        posture,
	}
	comp.apply(&info)
	return info
}

// buildAVProtection converts detected AV products into the AntivirusProtection
// summary, attaching ClamAV scan details when the product is ClamAV.
func buildAVProtection(avProducts []shared.AntivirusProduct) shared.AntivirusProtectionInfo {
	var avProtection shared.AntivirusProtectionInfo
	for _, av := range avProducts {
		details := shared.AntivirusDetails{
			ProductName:             av.Name,
			Vendor:                  "Unknown",
			Version:                 "Unknown",
			RealTimeProtectionState: "Unknown",
			ServiceStatus:           "Unknown",
			UpdateStatus:            "Unknown",
		}
		applyAVEnabledState(&details, av.Enabled)

		if strings.Contains(strings.ToLower(av.Name), "clamav") {
			scan := collectClamAVScanInfo()
			details.ScanInfo = &scan
		}
		avProtection.Products = append(avProtection.Products, details)
	}
	return avProtection
}

// applyAVEnabledState maps the raw "enabled"/"disabled" AV state string onto
// the RealTimeProtectionState and ServiceStatus fields.
func applyAVEnabledState(details *shared.AntivirusDetails, enabledStr string) {
	if strings.EqualFold(enabledStr, "enabled") {
		details.RealTimeProtectionState = "Enabled"
		details.ServiceStatus = "Running"
	} else if strings.EqualFold(enabledStr, "disabled") {
		details.RealTimeProtectionState = "Disabled"
		details.ServiceStatus = "Stopped"
	}
}

// collectClamAVScanInfo reads the ClamAV log for the most recent scan summary
// time, scanned-file count, and any infected-file detections. Only the newest
// "SCAN SUMMARY" block is considered; older scans in the log are ignored. The
// result is "Unknown" until a summary's infected-file count has been read.
func collectClamAVScanInfo() shared.SecurityScanInfo {
	var scan shared.SecurityScanInfo
	scan.LastScanTime = "Unknown"
	scan.ScanType = "Scheduled/On-Demand"
	scan.ScanResult = stateUnknown

	logData, err := os.ReadFile(securityHostRoot + "/var/log/clamav/clamav.log")
	if err != nil {
		return scan
	}
	lines := strings.Split(string(logData), "\n")
	start := 0
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], "SCAN SUMMARY") {
			start = i
			break
		}
	}
	for _, line := range lines[start:] {
		parseClamAVLogLine(strings.TrimSpace(line), &scan)
	}
	return scan
}

// clamAVTimestampSep separates the ctime prefix ClamAV writes on log lines
// (e.g. "Wed Oct  7 02:00:01 2026 -> ") from the message.
const clamAVTimestampSep = " -> "

// parseClamAVLogLine inspects a single ClamAV log line, updating scan with
// the scan summary time, scanned-file count, and infected-file details.
func parseClamAVLogLine(line string, scan *shared.SecurityScanInfo) {
	if strings.Contains(line, "SCAN SUMMARY") {
		if ts, _, ok := strings.Cut(line, clamAVTimestampSep); ok && ts != "" {
			scan.LastScanTime = ts
		}
	}
	if strings.Contains(line, "Scanned files:") {
		if count, ok := parseClamAVCount(line); ok {
			scan.ScannedFilesCount = int64(count)
		}
	}
	if strings.Contains(line, "Infected files:") {
		count, ok := parseClamAVCount(line)
		if ok && count == 0 {
			scan.ScanResult = "Clean"
		}
		if ok && count > 0 {
			scan.ScanResult = "Threats Detected"
			scan.RecentThreats = append(scan.RecentThreats, shared.ThreatDetails{
				ThreatName:    "Infected File",
				Severity:      "High",
				FilePath:      "Check /var/log/clamav/clamav.log",
				ActionTaken:   "Detected",
				DetectionTime: scan.LastScanTime,
			})
		}
	}
}

// parseClamAVCount extracts the integer count from a "Label: N" style ClamAV
// log line. The count follows the last ':', so a timestamp prefix such as
// "Wed Oct  7 02:00:01 2026 -> " does not affect it.
func parseClamAVCount(line string) (int, bool) {
	idx := strings.LastIndex(line, ":")
	if idx < 0 {
		return 0, false
	}
	var count int
	if _, err := fmt.Sscanf(strings.TrimSpace(line[idx+1:]), "%d", &count); err != nil {
		return 0, false
	}
	return count, true
}

// edrCandidate describes a known EDR/XDR product to probe for on Linux: its
// systemd service name, the process name to look for as a fallback, and the
// human-facing product/vendor names.
type edrCandidate struct {
	svc    string
	name   string
	vendor string
	proc   string
}

func collectEDRInfo() shared.EDRXDRDetectionInfo {
	var info shared.EDRXDRDetectionInfo
	knownEDR := []edrCandidate{
		{crowdStrikeFalconService, crowdStrikeFalconName, "CrowdStrike", crowdStrikeFalconService},
		{"sentinelone", "SentinelOne Singularity", "SentinelOne", "sentineld"},
		{"wazuh-agent", "Wazuh Agent", "Wazuh", "wazuh-agentd"},
		{"velociraptor", "Velociraptor", "Velociraptor", "velociraptor"},
		{"osqueryd", "Osquery", "Osquery", "osqueryd"},
	}

	runningProcs := runningProcNames()

	for _, e := range knownEDR {
		installed, status, startup := detectEDRServiceState(e, runningProcs)
		if !installed {
			continue
		}
		info.Agents = append(info.Agents, buildEDRAgent(e, status, startup))
	}
	return info
}

// runningProcNames returns the set of process comm names currently running,
// read from /proc/<pid>/comm.
func runningProcNames() map[string]bool {
	running := make(map[string]bool)
	entries, err := os.ReadDir(securityHostRoot + "/proc")
	if err != nil {
		return running
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		var pid int
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil {
			continue
		}
		comm, err := os.ReadFile(securityHostRoot + "/proc/" + e.Name() + "/comm")
		if err != nil {
			continue
		}
		running[strings.TrimSpace(string(comm))] = true
	}
	return running
}

// systemdUnitState asks systemd about a unit; ok is false when it can't be
// asked. A stopped unit and one that doesn't exist both make "is-active" fail
// with "inactive", so LoadState decides whether the product is there (#718).
func systemdUnitState(unit string) (unitState, bool) {
	out, err := securityRunCommand("systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState")
	if err != nil {
		return unitState{}, false
	}
	return parseUnitShow(out)
}

// detectEDRServiceState probes systemd (and, as a fallback, the running
// process table) to determine whether an EDR candidate is installed and its
// current service status/startup mode.
func detectEDRServiceState(e edrCandidate, runningProcs map[string]bool) (installed bool, status, startup string) {
	status = "Stopped"
	startup = "Disabled"

	if u, ok := systemdUnitState(e.svc); ok && u.installed {
		installed = true
		if u.active {
			status = "Running"
		}
		if u.enabled {
			startup = "Auto"
		}
	}

	if !installed && runningProcs[e.proc] {
		installed = true
		status = "Running"
		startup = "Manual"
	}

	return installed, status, startup
}

// buildEDRAgent constructs the agent details for an installed EDR candidate,
// deriving health from its service status.
func buildEDRAgent(e edrCandidate, status, startup string) shared.EDRXDRAgentDetails {
	agent := shared.EDRXDRAgentDetails{
		AgentName:              e.name,
		Vendor:                 e.vendor,
		AgentVersion:           "Unknown",
		ServiceStatus:          status,
		HealthStatus:           "Healthy",
		ConnectivityStatus:     "Unknown",
		TamperProtectionStatus: "Unknown",
		Installed:              true,
		Running:                status == "Running",
		Stopped:                status == "Stopped",
		Disabled:               startup == "Disabled",
	}

	if status == "Running" {
		agent.Healthy = true
	} else {
		agent.HealthStatus = "Unhealthy"
		agent.Unhealthy = true
		agent.Offline = true
	}

	return agent
}

// collectDeviceEncryption reports whether the root and home file systems are
// on LUKS; everything is "Unknown" when lsblk can't tell. MOUNTPOINTS needs
// util-linux 2.37 and lsblk rejects an unknown column, so older systems are
// asked again for MOUNTPOINT.
func collectDeviceEncryption() shared.DeviceEncryptionInfo {
	for _, mounts := range []string{"MOUNTPOINTS", "MOUNTPOINT"} {
		out, err := securityRunCommand("lsblk", "--json", "-o", "NAME,TYPE,FSTYPE,"+mounts)
		if err != nil {
			continue
		}
		if enc, ok := linuxDiskEncryption(out); ok {
			enc.RecoveryKeyBackupStatus = stateUnknown
			return enc
		}
		break
	}
	return unknownDeviceEncryption()
}

func collectHardwareSecurity() shared.HardwareSecurityInfo {
	var hw shared.HardwareSecurityInfo
	hw.SecureBootStatus = collectSecureBoot()
	hw.TPMStatus, hw.TPMVersion = collectTPM()
	hw.SecureEnclaveStatus = "Unsupported"
	hw.ActivationLockStatus = "Unsupported"
	return hw
}

// collectTPM reports the TPM's state and version. The kernel creates
// /sys/class/tpm whether or not there is a TPM; only a tpm<N> entry in it
// means one is there, and it's usable when it has a device node (#730).
func collectTPM() (status, version string) {
	entries, err := os.ReadDir(securityHostRoot + "/sys/class/tpm")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return stateUnknown, stateUnknown
	}
	var tpms []string
	for _, e := range entries {
		// tpmrm<N> is the resource manager of the same TPM.
		if n, ok := strings.CutPrefix(e.Name(), "tpm"); ok {
			if _, err := strconv.Atoi(n); err == nil {
				tpms = append(tpms, e.Name())
			}
		}
	}
	if len(tpms) == 0 {
		tpms = []string{"tpm0"}
		if !hostFileExists("/dev/tpm0") {
			return "Unsupported", "None"
		}
	}
	for _, name := range tpms {
		if hostFileExists("/dev/" + name) {
			return "Enabled", tpmVersion("/sys/class/tpm/" + name)
		}
	}
	return "Disabled", tpmVersion("/sys/class/tpm/" + tpms[0])
}

// tpmVersion reads a TPM's version: tpm_version_major since Linux 5.6, else
// the ACPI description where the driver has one.
func tpmVersion(dir string) string {
	if major, err := readHostFile(dir + "/tpm_version_major"); err == nil {
		return tpmMajorVersion(major)
	}
	if desc, err := readHostFile(dir + "/device/description"); err == nil {
		for _, v := range []string{"2.0", "1.2"} {
			if strings.Contains(desc, v) {
				return v
			}
		}
	}
	return stateUnknown
}

// sshSettings is the sshd configuration reported in the posture: the
// PermitRootLogin, PasswordAuthentication and PubkeyAuthentication states
// ("Enabled", "Disabled", "Unknown" or "Not installed").
type sshSettings struct {
	rootLogin    string
	passwordAuth string
	pubkeyAuth   string
}

// sshNotInstalled and sshUnknown are the states reported for all three
// settings when sshd isn't on the host, or its config can't be read.
const (
	sshNotInstalled = "Not installed"
	sshUnknown      = "Unknown"
)

// sshdConfigDir is where sshd resolves relative Include paths.
const sshdConfigDir = "/etc/ssh"

// sshdBinaryPaths are sshd's install locations (the same as binpath's).
var sshdBinaryPaths = []string{"/usr/sbin/sshd", "/sbin/sshd"}

// maxSSHIncludeDepth bounds Include nesting, as sshd does, so an Include
// loop can't recurse forever.
const maxSSHIncludeDepth = 16

// runSSHDTest runs `sshd -T`; swapped in tests. It never runs in host-root
// mode, where sshd would read the real host's config, not the fixture tree.
var runSSHDTest = func() (string, error) {
	if securityHostRoot != "" {
		return "", errors.New("sshd -T is not run against a host root")
	}
	return securityRunCommand("sshd", "-T")
}

// collectSSHConfig works out sshd's global settings from the default config,
// /etc/ssh/sshd_config: what applies to a connection no Match block matches
// (an sshd started with -f on another file isn't covered). It prefers
// `sshd -T`, which prints the effective config (defaults, Include files and
// all), and falls back to parsing the config files when that fails (missing
// host keys, an invalid config). When neither the sshd binary nor
// sshd_config exists, all three settings are "Not installed", unless a
// standard sshd unit is running, which makes them "Unknown".
func collectSSHConfig() sshSettings {
	configPath := securityHostRoot + sshdConfigDir + "/sshd_config"
	_, cfgErr := os.Stat(configPath)
	if !sshdInstalled() && cfgErr != nil {
		if sshdServiceActive() {
			return sshSettings{sshUnknown, sshUnknown, sshUnknown}
		}
		return sshSettings{sshNotInstalled, sshNotInstalled, sshNotInstalled}
	}
	if out, err := runSSHDTest(); err == nil {
		if s, ok := parseSSHEffectiveConfig(out); ok {
			return s
		}
	}
	var lines []string
	if err := readSSHGlobalConfig(configPath, 0, &lines); err != nil {
		return sshSettings{sshUnknown, sshUnknown, sshUnknown}
	}
	root, pw, pk := parseSSHConfigData(strings.Join(lines, "\n"))
	return sshSettings{root, pw, pk}
}

// sshdInstalled reports whether the sshd binary is at one of its install paths.
func sshdInstalled() bool {
	for _, p := range sshdBinaryPaths {
		if info, err := os.Stat(securityHostRoot + p); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

// sshdServiceActive reports whether the ssh or sshd systemd unit is active.
// A daemon running under another unit name isn't detected.
func sshdServiceActive() bool {
	for _, unit := range []string{"ssh", "sshd"} {
		if out, err := securityRunCommand("systemctl", "is-active", unit); err == nil && strings.TrimSpace(out) == "active" {
			return true
		}
	}
	return false
}

// parseSSHEffectiveConfig parses `sshd -T` output: one lowercase "key value"
// line per setting. ok is false unless all three settings are present.
func parseSSHEffectiveConfig(out string) (s sshSettings, ok bool) {
	var seen int
	for _, line := range strings.Split(out, "\n") {
		key, val, found := parseSSHConfigLine(line)
		if !found {
			continue
		}
		switch key {
		case "permitrootlogin":
			s.rootLogin = sshRootLoginState(val)
			seen |= 1
		case "passwordauthentication":
			s.passwordAuth = sshYesNoState(val)
			seen |= 2
		case "pubkeyauthentication":
			s.pubkeyAuth = sshYesNoState(val)
			seen |= 4
		}
	}
	return s, seen == 7
}

// readSSHGlobalConfig appends the global lines of the sshd_config at path to
// lines, in the order sshd reads them: Include directives are replaced by the
// files they match (sorted, relative paths resolved against /etc/ssh, quotes
// removed), and a Match block ends the global section of the file it's in.
// Only an unreadable top-level file is an error; an Include that matches
// nothing is skipped, as sshd does. So is one outside /etc/ssh: the agent
// reads only sshd's own config directory.
func readSSHGlobalConfig(path string, depth int, lines *[]string) error {
	visited := make(map[string]bool)
	return readSSHGlobalConfigInner(path, depth, lines, visited)
}

func readSSHGlobalConfigInner(path string, depth int, lines *[]string, visited map[string]bool) error {
	if depth > maxSSHIncludeDepth {
		return nil
	}
	// Resolve the path to its canonical form to detect cycles (e.g. a glob
	// pattern that matches the file currently being read).
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if visited[abs] {
		return nil
	}
	visited[abs] = true

	// #nosec G304 G703 - sshd_config and the files it Includes, under the fixed /etc/ssh tree
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, val, ok := parseSSHConfigLine(line)
		if !ok {
			continue
		}
		switch key {
		case "match":
			return nil
		case "include":
			// sshd allows multiple space-separated glob patterns on one Include
			// line. Collect them from the raw line rather than relying on val
			// (which only holds the first token), but strip the keyword itself.
			rawFields := strings.Fields(strings.TrimSpace(line))
			patterns := rawFields[1:]
			// Fallback: if re-tokenisation produced nothing, use the parsed val.
			if len(patterns) == 0 {
				patterns = []string{val}
			}
			for _, pattern := range patterns {
				pattern = strings.Trim(pattern, `"`)
				if !strings.HasPrefix(pattern, "/") {
					pattern = sshdConfigDir + "/" + pattern
				}
				pattern = filepath.Clean(pattern)
				if !strings.HasPrefix(pattern, sshdConfigDir+"/") {
					continue
				}
				matches, _ := filepath.Glob(securityHostRoot + pattern)
				for _, m := range matches {
					_ = readSSHGlobalConfigInner(m, depth+1, lines, visited)
				}
			}
		default:
			*lines = append(*lines, line)
		}
	}
	return nil
}

// parseSSHConfigData parses sshd_config text and returns the PermitRootLogin,
// PasswordAuthentication and PubkeyAuthentication states. As in sshd, the
// first value for a keyword wins, parsing stops at the first Match block, and
// a keyword that is never set takes the OpenSSH default (PermitRootLogin
// prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes).
// A value sshd wouldn't accept reads as "Unknown".
func parseSSHConfigData(data string) (rootLogin, passwordAuth, pubkeyAuth string) {
	for _, line := range strings.Split(data, "\n") {
		key, val, ok := parseSSHConfigLine(line)
		if !ok {
			continue
		}
		switch key {
		case "match":
			return sshDefault(rootLogin, "Disabled"), sshDefault(passwordAuth, "Enabled"), sshDefault(pubkeyAuth, "Enabled")
		case "permitrootlogin":
			if rootLogin == "" {
				rootLogin = sshRootLoginState(val)
			}
		case "passwordauthentication":
			if passwordAuth == "" {
				passwordAuth = sshYesNoState(val)
			}
		case "pubkeyauthentication":
			if pubkeyAuth == "" {
				pubkeyAuth = sshYesNoState(val)
			}
		}
	}
	return sshDefault(rootLogin, "Disabled"), sshDefault(passwordAuth, "Enabled"), sshDefault(pubkeyAuth, "Enabled")
}

// sshDefault returns state, or def when the keyword was never set.
func sshDefault(state, def string) string {
	if state == "" {
		return def
	}
	return state
}

// parseSSHConfigLine extracts a lower-cased key/value pair from a single
// sshd_config line. ok is false for comments and lines without a value.
func parseSSHConfigLine(line string) (key, val string, ok bool) {
	l := strings.TrimSpace(line)
	if strings.HasPrefix(l, "#") {
		return "", "", false
	}
	fields := strings.Fields(l)
	if len(fields) < 2 {
		return "", "", false
	}
	return strings.ToLower(fields[0]), strings.ToLower(fields[1]), true
}

// sshYesNoState maps a "yes"/"no" sshd_config value to "Enabled"/"Disabled",
// and anything else to "Unknown".
func sshYesNoState(val string) string {
	switch val {
	case "yes":
		return "Enabled"
	case "no":
		return "Disabled"
	}
	return sshUnknown
}

// sshRootLoginState maps a PermitRootLogin value. Only "yes" allows root to
// log in with a password; prohibit-password (and its legacy alias
// without-password) and forced-commands-only allow keys only.
func sshRootLoginState(val string) string {
	switch val {
	case "prohibit-password", "without-password", "forced-commands-only":
		return "Disabled"
	}
	return sshYesNoState(val)
}

// countAptSecurityUpdates counts pending security updates from apt-get -s upgrade output.
// Only lines from a *-security pocket are counted (identified by the "-security" suffix).
func countAptSecurityUpdates(output string) int {
	count := 0
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "Inst ") && strings.Contains(strings.ToLower(line), "-security") {
			count++
		}
	}
	return count
}

// countYumSecurityUpdates counts pending security updates from yum check-update --security output.
// Package lines contain a "." (name.arch) or "-" (version separator).
func countYumSecurityUpdates(output string) int {
	count := 0
	for _, line := range strings.Split(output, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if l == "" || strings.HasPrefix(l, "loaded") || strings.HasPrefix(l, "last") {
			continue
		}
		if strings.Contains(l, "security") && (strings.Contains(line, ".") || strings.Contains(line, "-")) {
			count++
		}
	}
	return count
}

func collectIdentityAccessControl(ssh sshSettings) shared.IdentityAccessControlInfo {
	return identityAccessControl(ssh, pendingSecurityPatchCount())
}

// identityAccessControl builds the identity summary from the SSH settings
// and the pending security patch count, which collectSecurity gets from
// separate checks. A nil count means the update check failed: the status is
// "Unknown" and no count is sent (#713).
func identityAccessControl(ssh sshSettings, pendingPatches *int) shared.IdentityAccessControlInfo {
	var id shared.IdentityAccessControlInfo
	id.SSHRootLogin = ssh.rootLogin
	id.SSHPasswordAuth = ssh.passwordAuth

	id.SudoPrivilege = detectSudoPrivilegeState()

	id.PatchComplianceStatus = patchCompliance(pendingPatches)
	id.PendingSecurityPatches = pendingPatches

	return id
}

// detectSudoPrivilegeState checks /etc/group for a sudo or wheel group,
// reporting whether sudo access is configured as expected.
func detectSudoPrivilegeState() string {
	data, err := os.ReadFile(securityHostRoot + "/etc/group")
	if err != nil {
		return "Unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) >= 4 && (parts[0] == "sudo" || parts[0] == "wheel") {
			return "Configured"
		}
	}
	return "Misconfigured"
}

// pendingSecurityPatchCount queries the system's package manager for the
// number of pending security updates, trying apt-check, then apt-get, then
// yum (also dnf's name on RHEL and Fedora) in turn. It returns nil when none
// of them is there or the query fails.
func pendingSecurityPatchCount() *int {
	switch {
	case hostFileExists("/usr/lib/update-notifier/apt-check"):
		return pendingPatchesFromAptCheck()
	case hostFileExists("/usr/bin/apt-get"):
		return pendingPatchesFromAptGet()
	case hostFileExists("/usr/bin/yum"):
		return pendingPatchesFromYum()
	}
	return nil
}

// pendingPatchesFromAptCheck parses the "N;M" output of apt-check, where M is
// the count of pending security updates. apt-check writes that summary to
// stderr (stdout is empty), so combined output is read and the last line,
// which follows any Python warnings, is parsed.
func pendingPatchesFromAptCheck() *int {
	out, exitCode, err := securityRunCommandOutput("/usr/lib/update-notifier/apt-check")
	if err != nil || exitCode != 0 {
		return nil
	}
	out = strings.TrimSpace(out)
	if i := strings.LastIndex(out, "\n"); i >= 0 {
		out = out[i+1:]
	}
	_, security, ok := strings.Cut(strings.TrimSpace(out), ";")
	if !ok {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(security))
	if err != nil {
		return nil
	}
	return &n
}

func pendingPatchesFromAptGet() *int {
	out, err := securityRunCommand("apt-get", "-s", "upgrade")
	if err != nil {
		return nil
	}
	return shared.Int(countAptSecurityUpdates(out))
}

// pendingPatchesFromYum runs yum check-update --security, which exits 100
// when updates are available and 0 when there are none; RunCommandOutput
// captures output for both exit codes. Exit 100 with no line recognised as a
// security update is a contradiction, not a 0.
func pendingPatchesFromYum() *int {
	out, exitCode, err := securityRunCommandOutput("yum", "check-update", "--security")
	if err != nil || (exitCode != 0 && exitCode != 100) {
		return nil
	}
	n := countYumSecurityUpdates(out)
	if exitCode == 100 && n == 0 {
		return nil
	}
	return &n
}

func collectNetworkExposure(ports []shared.ListeningPort, ssh sshSettings, check firewallCheck) shared.NetworkExposureAccessInfo {
	info := analyzeNetworkExposure(ports, check)
	info.SSHRootLoginStatus = ssh.rootLogin
	info.SSHPasswordAuthStatus = ssh.passwordAuth
	info.SSHKeyAuthStatus = ssh.pubkeyAuth
	return info
}

// collectUSBMassStorage checks whether USB mass storage is active or explicitly
// blocked on Linux.
// If the usb_storage kernel module is loaded, a device is (or was recently)
// connected and mass storage is enabled. If the module is not loaded but is
// blacklisted in /etc/modprobe.d, it has been administratively disabled.
// "unknown" is returned when the module is absent but not explicitly blocked —
// this is normal when no USB drive is connected on an otherwise unrestricted system.
func collectUSBMassStorage() string {
	if _, err := os.Stat(securityHostRoot + "/sys/module/usb_storage"); err == nil {
		return "enabled"
	}
	if state := usbStorageStateFromModprobeDir(securityHostRoot + "/etc/modprobe.d"); state != "" {
		return state
	}
	return "unknown"
}

// usbStorageStateFromModprobeDir scans *.conf files in dir for a blacklist or
// install-to-true/false directive that disables the usb_storage module.
// Returns "disabled" when found, "" otherwise (including when dir is unreadable).
func usbStorageStateFromModprobeDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		if state := usbStorageStateFromConfFile(filepath.Join(dir, e.Name())); state != "" {
			return state
		}
	}
	return ""
}

// usbStorageStateFromConfFile checks a single modprobe.d conf file for directives
// that disable usb_storage. Returns "disabled" when found, "" otherwise.
func usbStorageStateFromConfFile(path string) string {
	data, err := os.ReadFile(path) // #nosec G304 — path comes from os.ReadDir, not user input
	if err != nil || !modprobeBlocksUSBStorage(string(data)) {
		return ""
	}
	return "disabled"
}

// collectAV asks systemd for the known AV daemons. A product with several unit
// names is reported once, as enabled when any of its units is active.
func collectAV() []shared.AntivirusProduct {
	var products []shared.AntivirusProduct
	index := map[string]int{}
	for _, svc := range knownAVServices {
		u, ok := systemdUnitState(svc.service)
		if !ok || !u.installed {
			continue
		}
		i, seen := index[svc.name]
		if !seen {
			i = len(products)
			index[svc.name] = i
			products = append(products, shared.AntivirusProduct{
				Name:     svc.name,
				Enabled:  "disabled",
				UpToDate: "unknown",
				Source:   "service",
			})
		}
		if u.active {
			products[i].Enabled = "enabled"
		}
	}
	return products
}

func collectCoreIsolation() shared.CoreIsolationInfo {
	return shared.CoreIsolationInfo{
		SELinuxMode:     collectSELinux(),
		AppArmorEnabled: collectAppArmor(),
		KernelLockdown:  collectKernelLockdown(),
	}
}

// collectSELinux reads the SELinux enforcement mode from sysfs or sestatus.
func collectSELinux() string {
	if data, err := os.ReadFile(securityHostRoot + "/sys/fs/selinux/enforce"); err == nil {
		switch strings.TrimSpace(string(data)) {
		case "1":
			return "enforcing"
		case "0":
			return "permissive"
		}
	}
	if output, err := securityRunCommand("sestatus"); err == nil {
		if mode := parseSEStatusOutput(output); mode != "" {
			return mode
		}
	}
	return "unknown"
}

// parseSEStatusOutput extracts the SELinux mode from sestatus output.
func parseSEStatusOutput(output string) string {
	for _, line := range strings.Split(output, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "selinux status:") && strings.Contains(lower, "disabled") {
			return "disabled"
		}
		if strings.HasPrefix(lower, "current mode:") {
			parts := strings.Fields(line)
			if len(parts) > 0 {
				mode := strings.ToLower(parts[len(parts)-1])
				if mode == "enforcing" || mode == "permissive" {
					return mode
				}
			}
		}
	}
	return ""
}

// collectAppArmor returns true when AppArmor is loaded.
func collectAppArmor() bool {
	if _, err := os.Stat(securityHostRoot + "/sys/kernel/security/apparmor"); err == nil {
		return true
	}
	_, err := securityRunCommand("aa-status", "--enabled")
	return err == nil
}

// collectKernelLockdown reads the active kernel lockdown mode from sysfs.
// The active mode is enclosed in brackets: "none [integrity] confidentiality"
func collectKernelLockdown() string {
	data, err := os.ReadFile(securityHostRoot + "/sys/kernel/security/lockdown")
	if err != nil {
		return "unknown"
	}
	content := string(data)
	for _, mode := range []string{"confidentiality", "integrity", "none"} {
		if strings.Contains(content, "["+mode+"]") {
			return mode
		}
	}
	return "unknown"
}

// collectSecureBoot checks UEFI Secure Boot state via mokutil or EFI variables.
func collectSecureBoot() string {
	if output, err := securityRunCommand("mokutil", "--sb-state"); err == nil {
		lower := strings.ToLower(strings.TrimSpace(output))
		if strings.Contains(lower, "secureboot enabled") {
			return "enabled"
		}
		if strings.Contains(lower, "secureboot disabled") {
			return "disabled"
		}
	}
	return secureBootFromEFIVars(securityHostRoot + "/sys/firmware/efi/efivars")
}

// secureBootFromEFIVars reads the SecureBoot EFI variable from efivarsDir.
// The variable is 5 bytes: 4-byte attribute header + 1 value byte (1=enabled, 0=disabled).
func secureBootFromEFIVars(efivarsDir string) string {
	entries, err := os.ReadDir(efivarsDir)
	if err != nil {
		return "unknown"
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "SecureBoot-") {
			// #nosec G304 - path is an entry returned by os.ReadDir(efivarsDir)
			data, rerr := os.ReadFile(filepath.Join(efivarsDir, e.Name()))
			if rerr == nil && len(data) >= 5 {
				if data[4] == 1 {
					return "enabled"
				}
				return "disabled"
			}
			break
		}
	}
	return "unknown"
}
