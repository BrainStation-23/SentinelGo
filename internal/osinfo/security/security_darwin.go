package security

import (
	"os"
	"regexp"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// Seams for the command runner and filesystem probes used by this file. They
// are variables only so tests can substitute canned output and a fake
// filesystem; production always uses the real implementations.
var (
	darwinRunCommand       = shared.RunCommand
	darwinRunCommandOutput = shared.RunCommandOutput
	darwinLookupBinary     = shared.LookupBinary
	darwinStat             = os.Stat
	darwinReadFile         = os.ReadFile
)

const avCrowdStrikeFalcon = "CrowdStrike Falcon"

// knownAVApps maps known AV installation paths to product names.
var knownAVApps = []struct {
	path string
	name string
}{
	{"/Applications/Malwarebytes.app", "Malwarebytes"},
	{"/Applications/Falcon.app", avCrowdStrikeFalcon},
	{"/Library/CS/falconctl", avCrowdStrikeFalcon},
	{"/Library/Application Support/CrowdStrike/Falcon", avCrowdStrikeFalcon},
	{"/Applications/SentinelOne Extensions.app", "SentinelOne"},
	{"/Applications/ESET Endpoint Security.app", "ESET Endpoint Security"},
	{"/Applications/Sophos/Sophos Anti-Virus.app", "Sophos AV"},
	{"/Library/Sophos Anti-Virus Extension", "Sophos AV"},
}

// collectSecurity runs its checks at the same time and times each one
// (#682, as #680 did on Windows), then derives the summaries from their
// results. Each check writes only its own variables; the Software Update
// list (`softwareupdate -l`, which asks Apple's servers) is a check of its
// own so its time shows in -debug-dump.
func collectSecurity() shared.SecurityInfo {
	var (
		profiles      []shared.FirewallProfile
		macFw         macFirewall
		avProducts    []shared.AntivirusProduct
		coreIsolation shared.CoreIsolationInfo
		secureBoot    string
		ports         []shared.ListeningPort
		usb           string
		builtin       appleMalwareTools
		edrXdr        shared.EDRXDRDetectionInfo
		devEnc        shared.DeviceEncryptionInfo
		hwSec         shared.HardwareSecurityInfo
		idAccess      shared.IdentityAccessControlInfo
		swUpdates     softwareUpdateList
		comp          macCompliance
	)
	runChecks(append([]check{
		{"software_update", func() { swUpdates = listSoftwareUpdates() }},
		{"device_encryption", func() { devEnc = collectDeviceEncryption() }},
		{"hardware_security", func() { hwSec = collectHardwareSecurity() }},
		{"identity_access", func() { idAccess = collectIdentityAccess() }},
		{"firewall", func() {
			profiles = collectFirewallProfiles()
			macFw = readMacFirewall(profiles)
		}},
		{"antivirus", func() { avProducts = collectAV() }},
		{"xprotect", func() { builtin = collectAppleMalwareTools() }},
		{"core_isolation", func() { coreIsolation = collectCoreIsolation() }},
		{"secure_boot", func() { secureBoot = collectSecureBoot() }},
		{"listening_ports", func() { ports = collectListeningPorts() }},
		{"usb_storage", func() { usb = collectUSBMassStorage() }},
		{"edr", func() { edrXdr = collectEDRInfo() }},
	}, comp.checks()...)...)

	fwSec := collectFirewallSecurity(profiles)

	// XProtect is part of macOS, so it's listed as soon as it was found; the
	// products an administrator installed come first.
	avProtection := buildAVProtection(avProducts)
	avProtection.Products = append(avProtection.Products, builtin.details...)
	avProtection.XProtectVersion = builtin.xprotectVersion
	avProtection.MRTInstalled = builtin.mrtInstalled
	if builtin.xprotectVersion != "" {
		avProducts = append(avProducts, shared.AntivirusProduct{
			Name: xprotectName, Enabled: "unknown", UpToDate: "unknown", Source: "bundle",
		})
	}

	kernelHard := shared.KernelHardeningInfo{
		MemoryIntegrityEnabled: false,
		VBSEnabled:             false,
		SIPEnabled:             coreIsolation.SIPEnabled,
		USBMassStorageEnabled:  usb,
	}
	swUpdates.apply(&idAccess)
	fwCheck := darwinFirewallCheck(macFw, ports)
	netExposure := analyzeNetworkExposure(ports, fwCheck)

	posture := generatePostureSummary(fwSec, avProtection, edrXdr, devEnc, hwSec, idAccess, netExposure)

	info := shared.SecurityInfo{
		AntivirusProducts:     avProducts,
		FirewallEnabled:       firewallEnabledReport(profiles),
		FirewallProfiles:      profiles,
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
// summary.
func buildAVProtection(avProducts []shared.AntivirusProduct) shared.AntivirusProtectionInfo {
	var avProtection shared.AntivirusProtectionInfo
	for _, av := range avProducts {
		details := unknownAVDetails(av.Name)
		applyAVEnabledState(&details, av.Enabled)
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

// The malware protection built into macOS.
const (
	xprotectName           = "XProtect"
	xprotectRemediatorName = "XProtect Remediator"
	mrtName                = "Malware Removal Tool"
)

// appleMalwareBundles are the tools' bundles and the name their updates have
// in the install history. macOS 15 and later keep the XProtect rules in use
// under /var/protected; MRT was replaced by XProtect Remediator in macOS 12.3.
var appleMalwareBundles = []struct {
	name    string
	receipt string
	paths   []string
}{
	{xprotectName, "XProtectPlistConfigData", []string{
		"/var/protected/xprotect/XProtect.bundle",
		"/Library/Apple/System/Library/CoreServices/XProtect.bundle",
		"/System/Library/CoreServices/XProtect.bundle",
	}},
	{xprotectRemediatorName, "XProtectPayloads", []string{
		"/Library/Apple/System/Library/CoreServices/XProtect.app",
	}},
	{mrtName, "MRTConfigData", []string{
		"/Library/Apple/System/Library/CoreServices/MRT.app",
		"/System/Library/CoreServices/MRT.app",
	}},
}

// appleMalwareTools is what the agent reports about the malware protection
// built into macOS.
type appleMalwareTools struct {
	xprotectVersion string
	mrtInstalled    bool
	details         []shared.AntivirusDetails
}

// collectAppleMalwareTools reports XProtect, XProtect Remediator and the
// Malware Removal Tool by the version of their bundles and the date that
// version was installed. macOS doesn't say whether they are running or what
// their last scan found, so those fields stay "Unknown" (#717).
func collectAppleMalwareTools() appleMalwareTools {
	var t appleMalwareTools
	history := parseInstallHistory(readPlist("/Library/Receipts/InstallHistory.plist"))
	for _, tool := range appleMalwareBundles {
		version, found := bundleVersion(tool.paths)
		if !found {
			continue
		}
		switch tool.name {
		case xprotectName:
			t.xprotectVersion = version
		case mrtName:
			t.mrtInstalled = true
		}
		d := unknownAVDetails(tool.name)
		d.Vendor = "Apple"
		if version != "" {
			d.Version = version
			d.LastUpdateTime = history.installedAt(tool.receipt, version)
		}
		if tool.name == mrtName {
			d.ScanInfo = collectMRTScanInfo()
		}
		t.details = append(t.details, d)
	}
	return t
}

// bundleVersion returns the newest CFBundleShortVersionString among the
// bundles that exist: XProtect may be at several paths, and macOS uses the
// newest. version is "" when a bundle is there but can't be read.
func bundleVersion(paths []string) (version string, found bool) {
	for _, p := range paths {
		if _, err := darwinStat(p); err != nil {
			continue
		}
		found = true
		info, _ := readPlist(p + "/Contents/Info.plist").(map[string]any)
		if v, _ := info["CFBundleShortVersionString"].(string); newerVersion(v, version) {
			version = v
		}
	}
	return version, found
}

// collectMRTScanInfo reads the last line of /var/log/MRT.log; nil when there
// is no log, which is normal.
func collectMRTScanInfo() *shared.SecurityScanInfo {
	mlog, err := darwinReadFile("/var/log/MRT.log")
	if err != nil {
		return nil
	}
	return parseMRTLog(string(mlog))
}

func collectEDRInfo() shared.EDRXDRDetectionInfo {
	var info shared.EDRXDRDetectionInfo
	knownEDR := []struct {
		path   string
		proc   string
		name   string
		vendor string
	}{
		{"/Library/CS/falconctl", "falcon-sensor", "CrowdStrike Falcon", "CrowdStrike"},
		{"/Applications/SentinelOne Extensions.app", "sentineld", "SentinelOne Singularity", "SentinelOne"},
		{"/Library/LaunchDaemons/com.wazuh.agent.plist", "wazuh-agent", "Wazuh Agent", "Wazuh"},
		{"/var/ossec", "wazuh-agent", "Wazuh Agent", "Wazuh"},
		{"/usr/local/bin/velociraptor", "velociraptor", "Velociraptor", "Velociraptor"},
		{"/var/db/osquery", "osqueryd", "Osquery", "Osquery"},
		{"/opt/osquery", "osqueryd", "Osquery", "Osquery"},
	}

	runningProcs := make(map[string]bool)
	psOut, psErr := darwinRunCommand("ps", "-axco", "comm")
	if psErr == nil {
		for _, line := range strings.Split(psOut, "\n") {
			runningProcs[strings.TrimSpace(line)] = true
		}
	}

	// Some products have more than one known path; report each product once.
	seen := make(map[string]bool)
	for _, e := range knownEDR {
		if seen[e.name] {
			continue
		}
		installed := false
		if _, err := darwinStat(e.path); err == nil {
			installed = true
		} else if runningProcs[e.proc] {
			installed = true
		}

		if !installed {
			continue
		}
		seen[e.name] = true

		isRunning := runningProcs[e.proc]
		status := "Stopped"
		if isRunning {
			status = "Running"
		} else if psErr != nil {
			status = stateUnknown
		}

		agent := shared.EDRXDRAgentDetails{
			AgentName:              e.name,
			Vendor:                 e.vendor,
			AgentVersion:           "Unknown",
			ServiceStatus:          status,
			HealthStatus:           "Healthy",
			ConnectivityStatus:     "Unknown",
			TamperProtectionStatus: "Unknown",
			Installed:              true,
			Running:                isRunning,
			Stopped:                status == "Stopped",
		}

		switch status {
		case "Running":
			agent.Healthy = true
		case stateUnknown:
			agent.HealthStatus = stateUnknown
		default:
			agent.HealthStatus = "Unhealthy"
			agent.Unhealthy = true
			agent.Offline = true
		}

		info.Agents = append(info.Agents, agent)
	}
	return info
}

func collectDeviceEncryption() shared.DeviceEncryptionInfo {
	output, err := darwinRunCommand("fdesetup", "status")
	if err != nil {
		return unknownDeviceEncryption()
	}
	enc := parseFileVaultStatus(output)
	keyOut, keyErr := darwinRunCommand("fdesetup", "haspersonalrecoverykey")
	if keyErr == nil && strings.Contains(strings.ToLower(keyOut), "true") {
		enc.RecoveryKeyBackupStatus = "Backed Up"
	}
	return enc
}

func collectHardwareSecurity() shared.HardwareSecurityInfo {
	hw := shared.HardwareSecurityInfo{
		TPMStatus:        "Unsupported",
		TPMVersion:       "None",
		SecureBootStatus: collectSecureBoot(),
	}
	hwOut, err := darwinRunCommand("system_profiler", "SPHardwareDataType")
	var appleSilicon bool
	appleSilicon, hw.ActivationLockStatus = parseMacHardware(hwOut)

	hw.SecureEnclaveStatus = stateUnknown
	if appleSilicon {
		hw.SecureEnclaveStatus = "Enabled"
		return hw
	}
	// Intel Macs with a T2 chip also have a Secure Enclave. SPHardwareDataType
	// does not name the T2; the iBridge report does. Only a Mac both reports
	// rule out has none.
	hasT2, t2Err := hasT2Chip()
	switch {
	case hasT2:
		hw.SecureEnclaveStatus = "Enabled"
	case err == nil && t2Err == nil:
		hw.SecureEnclaveStatus = "Unsupported"
	}
	return hw
}

// t2ChipPattern matches the T2 chip name as system_profiler SPiBridgeDataType
// reports it ("Model Name: Apple T2 Security Chip", older builds "Apple T2
// chip"). It requires the "Apple T2" word pair so that serial numbers and
// firmware strings that merely contain "T2" do not match.
var t2ChipPattern = regexp.MustCompile(`(?i)\bapple\s+t2\b`)

// hasT2Chip reports whether the iBridge report names an Apple T2 chip.
func hasT2Chip() (bool, error) {
	out, err := darwinRunCommand("system_profiler", "SPiBridgeDataType")
	return err == nil && t2ChipPattern.MatchString(out), err
}

// collectIdentityAccessControl reads the identity settings and the Software
// Update status one after the other. collectSecurity runs the two as
// separate checks instead.
func collectIdentityAccessControl() shared.IdentityAccessControlInfo {
	id := collectIdentityAccess()
	listSoftwareUpdates().apply(&id)
	return id
}

// collectIdentityAccess reads Touch ID, the bootstrap token and the secure
// token; the patch fields are left to softwareUpdateList. The agent runs as
// root, so the secure token is the console user's (#717); with nobody signed
// in it's "Unknown".
func collectIdentityAccess() shared.IdentityAccessControlInfo {
	id := shared.IdentityAccessControlInfo{
		TouchIDStatus:        stateUnknown,
		BootstrapTokenStatus: stateUnknown,
		SecureTokenStatus:    stateUnknown,
	}
	if out, err := darwinRunCommand("bioutil", "-read", "-system"); err == nil {
		id.TouchIDStatus = parseTouchIDStatus(out)
	}
	if out, err := darwinRunCommand("profiles", "status", "-type", "bootstraptoken"); err == nil {
		id.BootstrapTokenStatus = parseBootstrapToken(out)
	}
	if user, _, ok := consoleUser(); ok {
		// sysadminctl logs its answer to stderr, so read combined output.
		if out, _, err := darwinRunCommandOutput("sysadminctl", "-secureTokenStatus", user); err == nil {
			id.SecureTokenStatus = parseSecureTokenStatus(out)
		}
	}
	return id
}

// listSoftwareUpdates runs `softwareupdate -l`, which prints "No new software
// available." to stderr.
func listSoftwareUpdates() softwareUpdateList {
	out, code, err := darwinRunCommandOutput("softwareupdate", "-l")
	if err != nil || code != 0 {
		return softwareUpdateList{}
	}
	return parseSoftwareUpdates(out)
}

// collectAV checks for known AV app bundles. Gatekeeper isn't one: it only
// decides which apps may run, and is reported under application control.
func collectAV() []shared.AntivirusProduct {
	var products []shared.AntivirusProduct
	seen := map[string]bool{}

	for _, app := range knownAVApps {
		if seen[app.name] {
			continue
		}
		if _, err := darwinStat(app.path); err == nil {
			seen[app.name] = true
			products = append(products, shared.AntivirusProduct{
				Name:     app.name,
				Enabled:  "unknown",
				UpToDate: "unknown",
				Source:   "process",
			})
		}
	}

	return products
}

// collectFirewallProfiles queries the macOS Application Firewall state. It's
// on in state 1 ("Firewall is enabled.") and state 2 ("Firewall is blocking
// all non-essential incoming connections."), which doesn't say "enabled".
func collectFirewallProfiles() []shared.FirewallProfile {
	output, err := darwinRunCommand("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
	if err != nil {
		return nil
	}
	enabled, ok := parseSocketFilterState(output)
	if !ok {
		return nil
	}
	return []shared.FirewallProfile{{Name: "Application Firewall", Enabled: enabled}}
}

func collectCoreIsolation() shared.CoreIsolationInfo {
	return shared.CoreIsolationInfo{
		SIPEnabled: collectSIP(),
	}
}

// collectSIP reports the System Integrity Protection state via csrutil.
func collectSIP() string {
	output, err := darwinRunCommand("csrutil", "status")
	if err != nil {
		return "unknown"
	}
	return parseCsrutilStatus(output)
}

// collectSecureBoot infers Secure Boot state from the iBridge/T2 data type.
func collectSecureBoot() string {
	output, err := darwinRunCommand("system_profiler", "SPiBridgeDataType")
	if err != nil {
		return "unknown"
	}
	return parseMacSecureBoot(output)
}

// collectUSBMassStorage checks whether USB mass storage is permitted on macOS.
// On MDM-managed devices, plutil can read the applicationaccess managed preference
// plist and report the allowUSBRestricted policy directly. On unmanaged devices,
// a loaded IOUSBMassStorageClass kext confirms mass storage is active; otherwise
// the state cannot be determined without root or MDM access.
//
// The console's usb-storage-disable script blocks removable media at the
// automount layer and leaves the kext loaded, so its marker in
// /etc/auto_master is checked before kextstat (#653).
func collectUSBMassStorage() string {
	if state := usbStateFromMDM(); state != "" {
		return state
	}
	if b, err := darwinReadFile(autoMasterPath); err == nil && autoMasterBlocksUSB(string(b)) {
		return "disabled"
	}
	if kstat, err := darwinRunCommand("kextstat"); err == nil {
		if strings.Contains(kstat, "IOUSBMassStorageClass") {
			return "enabled"
		}
	}
	return "unknown"
}

const autoMasterPath = "/etc/auto_master"

// usbStateFromMDM reads the allowUSBRestricted key from the MDM-managed
// applicationaccess preference plist. Returns "" when the plist is absent,
// unreadable, or does not contain the key.
func usbStateFromMDM() string {
	out, err := darwinRunCommand("plutil", "-convert", "json", "-o", "-",
		"/Library/Managed Preferences/com.apple.applicationaccess.plist")
	if err != nil {
		return ""
	}
	return parseAllowUSBRestrictedJSON(out)
}

// unknownAVDetails is an antivirus entry with nothing read about it yet.
func unknownAVDetails(name string) shared.AntivirusDetails {
	return shared.AntivirusDetails{
		ProductName:             name,
		Vendor:                  stateUnknown,
		Version:                 stateUnknown,
		RealTimeProtectionState: stateUnknown,
		ServiceStatus:           stateUnknown,
		UpdateStatus:            stateUnknown,
	}
}
