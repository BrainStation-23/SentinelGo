package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"

	"sentinelgo/internal/osinfo/shared"
)

// Test seams: production always runs the real commands.
var (
	windowsRunCommand       = shared.RunCommand
	windowsRunCommandOutput = shared.RunCommandOutput
	windowsRunPowerShell    = shared.RunPowerShell
)

// collectSecurity runs the checks that need nothing else at the same time
// (#680), then derives the summaries from their results. One after another
// they took 35-50 s on a Windows 11 test machine, most of it the Windows
// Update search and manage-bde.
func collectSecurity() shared.SecurityInfo {
	var (
		profiles      []shared.FirewallProfile
		avProducts    []shared.AntivirusProduct
		coreIsolation shared.CoreIsolationInfo
		guards        guardStates
		secureBoot    string
		ports         []shared.ListeningPort
		usb           string
		fw            winFirewall
		fwOK          bool
		defender      *shared.WindowsDefenderDetails
		edrXdr        shared.EDRXDRDetectionInfo
		devEnc        shared.DeviceEncryptionInfo
		hwSec         shared.HardwareSecurityInfo
		updates       missingUpdatesResult
		comp          winCompliance
	)
	runChecks(append([]check{
		{"missing_updates", func() { updates = cachedMissingUpdates() }},
		{"device_encryption", func() { devEnc = collectDeviceEncryption() }},
		{"hardware_security", func() { hwSec = collectHardwareSecurity() }},
		{"defender", func() { defender = collectWindowsDefenderDetails() }},
		{"windows_firewall", func() { fw, fwOK = collectWindowsFirewall() }},
		{"firewall_profiles", func() { profiles = collectFirewallProfiles() }},
		{"antivirus", func() { avProducts = collectAV() }},
		{"core_isolation", func() { coreIsolation, guards = collectCoreIsolation() }},
		{"secure_boot", func() { secureBoot = collectSecureBoot() }},
		{"listening_ports", func() { ports = collectListeningPorts() }},
		{"usb_storage", func() { usb = collectUSBMassStorage() }},
		{"edr", func() { edrXdr = collectEDRInfo() }},
	}, comp.checks()...)...)

	profiles = resolveWindowsFirewallProfiles(profiles, fw, fwOK)
	fwSec := collectFirewallSecurity(profiles)
	fwCheck := unknownCheck(reasonUnreadable)
	if fwOK {
		fwCheck = fw.withRPC(fw.rpcPorts, ports).checker(systemInterfaceIndex)
		fwSec.NetworkProfiles = fw.networkProfiles()
	}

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
		if strings.EqualFold(av.Enabled, "enabled") {
			details.RealTimeProtectionState = "Enabled"
			details.ServiceStatus = "Running"
		} else if strings.EqualFold(av.Enabled, "disabled") {
			details.RealTimeProtectionState = "Disabled"
			details.ServiceStatus = "Stopped"
		}
		if strings.EqualFold(av.UpToDate, "yes") {
			details.UpdateStatus = "Up to Date"
		} else if strings.EqualFold(av.UpToDate, "no") {
			details.UpdateStatus = "Out of Date"
		}
		avProtection.Products = append(avProtection.Products, details)
	}
	avProtection.WindowsDefenderDetails = defender

	kernelHard := shared.KernelHardeningInfo{
		MemoryIntegrityEnabled: coreIsolation.MemoryIntegrityEnabled,
		VBSEnabled:             coreIsolation.VBSEnabled,
		USBMassStorageEnabled:  usb,
	}
	idAccess := collectIdentityAccessControl(guards, updates)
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
	comp.apply(&info, updates)
	return info
}

func collectWindowsDefenderDetails() *shared.WindowsDefenderDetails {
	output, err := windowsRunPowerShell(
		"Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureLastUpdated,QuickScanEndTime,FullScanEndTime | ConvertTo-Json -Compress")
	if err != nil {
		return nil
	}
	var details shared.WindowsDefenderDetails
	var raw map[string]interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(output)), &raw) != nil {
		return nil
	}
	// Without this the answer isn't Defender's status, and "off" would be a guess.
	if _, ok := raw["RealTimeProtectionEnabled"].(bool); !ok {
		return nil
	}

	applyDefenderBasicFields(&details, raw)
	applyDefenderPreferences(&details)
	details.ScanInfo = collectDefenderScanInfo(raw)

	return &details
}

// applyDefenderBasicFields fills the simple, non-scan fields of details from
// the Get-MpComputerStatus JSON output, and SmartScreen from the registry.
func applyDefenderBasicFields(details *shared.WindowsDefenderDetails, raw map[string]interface{}) {
	rtEnabled, _ := raw["RealTimeProtectionEnabled"].(bool)
	details.RealTimeProtectionEnabled = rtEnabled
	if tamper, ok := raw["IsTamperProtected"].(bool); ok {
		details.TamperProtectionEnabled = &tamper
	}

	sigTime, _ := raw["AntivirusSignatureLastUpdated"].(string)
	details.SignatureLastUpdated = sigTime

	details.SmartScreenEnabled = collectSmartScreen()
}

// mpPreferenceScript reads the Defender settings in force from
// Get-MpPreference: Controlled folder access and the ASR rules. It already
// merges Group Policy, Intune / Defender CSP and local (Set-MpPreference)
// settings, so it needs no per-source registry reads.
const mpPreferenceScript = "Get-MpPreference | Select-Object EnableControlledFolderAccess,AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions | ConvertTo-Json -Compress"

// applyDefenderPreferences fills Controlled folder access and the ASR rule
// counts from Get-MpPreference (#649, #651). When it fails (Defender absent
// or passive) Controlled folder access is left out, and the ASR
// count falls back to the Group Policy registry key.
func applyDefenderPreferences(details *shared.WindowsDefenderDetails) {
	output, err := windowsRunPowerShell(mpPreferenceScript)
	pref, ok := mpPreference{}, false
	if err == nil {
		pref, ok = parseMpPreference(output)
	}
	if !ok {
		details.ASRRulesCount = countASRRegistryBlock(queryASRPolicyRules())
		return
	}
	details.ControlledFolderAccessMode = pref.cfaMode
	if pref.cfaMode != "" {
		details.ControlledFolderAccess = shared.Bool(controlledFolderAccessOn(pref.cfaMode))
	}
	details.ASRRulesCount = pref.asrBlock
	details.ASRRulesAuditCount = pref.asrAudit
	details.ASRRulesWarnCount = pref.asrWarn
}

// queryASRPolicyRules lists the Group Policy ASR rule values; "" on error.
func queryASRPolicyRules() string {
	out, err := windowsRunCommand("reg", "query", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`)
	if err != nil {
		return ""
	}
	return out
}

// collectSmartScreen reads every SmartScreen source and applies Windows'
// precedence (#650). nil means unknown.
func collectSmartScreen() *bool {
	policy := parseRegDWORD(queryRegistry(
		`HKLM\SOFTWARE\Policies\Microsoft\Windows\System`, "EnableSmartScreen"), "EnableSmartScreen")
	mdm := parseRegDWORD(queryRegistry(
		`HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\SmartScreen`, "EnableSmartScreenInShell"), "EnableSmartScreenInShell")
	explorer := parseRegSZ(queryRegistry(
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer`, "SmartScreenEnabled"), "SmartScreenEnabled")
	return decideSmartScreen(policy, mdm, explorer).boolPtr()
}

// collectDefenderScanInfo builds the scan-time and recent-threats portion of
// the Windows Defender details.
func collectDefenderScanInfo(raw map[string]interface{}) *shared.SecurityScanInfo {
	threats, ok := collectRecentThreats()
	scan := defenderScanInfo(raw, threats, ok)
	return &scan
}

// collectRecentThreats queries recently detected Defender threats; ok is
// false when the query fails.
func collectRecentThreats() (threats []shared.ThreatDetails, ok bool) {
	out, err := windowsRunPowerShell(
		"Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpThreatDetection -ErrorAction Stop | Select-Object ThreatName,SeverityID,InitialDetectionTime,ActionID | ConvertTo-Json -Compress")
	if err != nil {
		return nil, false
	}
	for _, rt := range decodeAVProductsJSON(out) {
		if threat, ok := buildThreatDetails(rt); ok {
			threats = append(threats, threat)
		}
	}
	return threats, true
}

// buildThreatDetails converts one MSFT_MpThreatDetection record into a
// ThreatDetails entry. ok is false when the record has no threat name.
func buildThreatDetails(rt map[string]interface{}) (shared.ThreatDetails, bool) {
	name, _ := rt["ThreatName"].(string)
	if name == "" {
		return shared.ThreatDetails{}, false
	}
	var severityVal, actionVal float64
	if sev, ok := rt["SeverityID"].(float64); ok {
		severityVal = sev
	}
	if act, ok := rt["ActionID"].(float64); ok {
		actionVal = act
	}
	detTime, _ := rt["InitialDetectionTime"].(string)

	return shared.ThreatDetails{
		ThreatName:    name,
		Severity:      threatSeverityLabel(int(severityVal)),
		FilePath:      "Unknown",
		ActionTaken:   threatActionLabel(int(actionVal)),
		DetectionTime: detTime,
	}, true
}

// threatSeverityLabel maps MSFT_MpThreatDetection's SeverityID to a label.
func threatSeverityLabel(v int) string {
	switch v {
	case 1:
		return "Low"
	case 2:
		return "Medium"
	case 4:
		return "High"
	case 5:
		return "Critical"
	default:
		return "Unknown"
	}
}

// threatActionLabel maps MSFT_MpThreatDetection's ActionID to a label.
func threatActionLabel(v int) string {
	switch v {
	case 1:
		return "Cleaned"
	case 2:
		return "Quarantined"
	case 3:
		return "Removed"
	case 6:
		return "Allowed"
	default:
		return "Detected"
	}
}

// scServiceMissing is ERROR_SERVICE_DOES_NOT_EXIST, sc.exe's exit code for a
// service that isn't installed.
const scServiceMissing = 1060

func queryServiceStatus(svcName string) (exists bool, status string, startup string) {
	exists, status, startup, _ = readServiceStatus(svcName)
	return exists, status, startup
}

// readServiceStatus asks sc.exe about a service. known is false when sc.exe
// failed for any reason other than the service not being installed.
func readServiceStatus(svcName string) (exists bool, status, startup string, known bool) {
	out, code, err := windowsRunCommandOutput("sc.exe", "query", svcName)
	if err != nil || code != 0 {
		return false, "Stopped", "Disabled", err == nil && code == scServiceMissing
	}
	exists = true
	status = "Unknown"
	if strings.Contains(out, "RUNNING") {
		status = "Running"
	} else if strings.Contains(out, "STOPPED") {
		status = "Stopped"
	}

	qcOut, qcErr := windowsRunCommand("sc.exe", "qc", svcName)
	startup = "Auto"
	if qcErr == nil {
		if strings.Contains(qcOut, "DISABLED") {
			startup = "Disabled"
		} else if strings.Contains(qcOut, "DEMAND_START") {
			startup = "Manual"
		}
	}
	return exists, status, startup, true
}

// senseService is Microsoft Defender for Endpoint's service.
const senseService = "Sense"

// readMDEOnboardingState reads OnboardingState; a missing key or value means
// the device was never onboarded (0). readable is false on any other error.
func readMDEOnboardingState() (value int, readable bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status`, regAccess)
	if err != nil {
		return 0, errors.Is(err, registry.ErrNotExist)
	}
	defer func() { _ = k.Close() }()
	v, _, err := k.GetIntegerValue("OnboardingState")
	if err != nil {
		return 0, errors.Is(err, registry.ErrNotExist)
	}
	if v == 1 {
		return 1, true
	}
	return 0, true
}

// readMDEOnboarding is swapped in tests.
var readMDEOnboarding = readMDEOnboardingState

// falconVersion is the installed CrowdStrike Falcon version.
func falconVersion() string {
	out, err := windowsRunCommand("reg", "query", `HKLM\SOFTWARE\CrowdStrike\Falcon`, "/v", "version")
	if err != nil {
		return stateUnknown
	}
	if v := parseRegSZ(out, "version"); v != "" {
		return v
	}
	return stateUnknown
}

func collectEDRInfo() shared.EDRXDRDetectionInfo {
	var info shared.EDRXDRDetectionInfo
	knownEDR := []struct {
		svc    string
		name   string
		vendor string
	}{
		{"CSFalconService", "CrowdStrike Falcon", "CrowdStrike"},
		{"SentinelAgent", "SentinelOne Singularity", "SentinelOne"},
		{senseService, "Microsoft Defender for Endpoint", "Microsoft"},
		{"cyserver", "Cortex XDR", "Palo Alto Networks"},
		{"cbdaemon", "Carbon Black Cloud", "VMware"},
		{"Sophos System Protection", "Sophos MDR", "Sophos"},
		{"Elastic Agent", "Elastic Agent", "Elastic"},
		{"Wazuh", "Wazuh Agent", "Wazuh"},
		{"ir_agent", "Insight Agent", "Rapid7"},
		{"ArcticWolfAgent", "Arctic Wolf Agent", "Arctic Wolf"},
		{"HuntressAgent", "Huntress Agent", "Huntress"},
		{"CybereasonActiveProbe", "Cybereason", "Cybereason"},
		{"FortiEDRService", "FortiEDR", "Fortinet"},
		{"DesktopCentralAgent", "Endpoint Central Agent", "ManageEngine"},
		{"Velociraptor", "Velociraptor", "Velociraptor"},
		{"osqueryd", "Osquery", "Osquery"},
	}

	for _, e := range knownEDR {
		exists, status, startup := queryServiceStatus(e.svc)
		if e.svc == senseService {
			// Its service is on every Windows; only an onboarded one counts.
			value, readable := readMDEOnboarding()
			var onboarded bool
			onboarded, info.MDEOnboardingState = mdeOnboarding(exists, value, readable)
			exists = exists && onboarded
		}
		if !exists {
			continue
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
			Running:                status == "Running",
			Stopped:                status == "Stopped",
			Disabled:               startup == "Disabled",
		}

		if status != "Running" {
			agent.HealthStatus = "Unhealthy"
			agent.Unhealthy = true
			agent.Offline = true
		} else {
			agent.Healthy = true
		}

		if startup == "Disabled" {
			agent.Disabled = true
			agent.HealthStatus = "Unhealthy"
		}

		if e.svc == "CSFalconService" {
			agent.AgentVersion = falconVersion()
		}

		info.Agents = append(info.Agents, agent)
	}
	return info
}

func parseRegSZ(output, valueName string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(strings.ToLower(line), strings.ToLower(valueName)) {
			continue
		}
		parts := strings.Fields(line)
		for i, p := range parts {
			if strings.EqualFold(p, "REG_SZ") && i+1 < len(parts) {
				return strings.Join(parts[i+1:], " ")
			}
		}
	}
	return ""
}

func collectDeviceEncryption() shared.DeviceEncryptionInfo {
	if out, err := windowsRunCommand("manage-bde", "-status", "C:"); err == nil {
		return parseManageBDE(out, false)
	}
	if out, err := windowsRunCommand("manage-bde", "-status"); err == nil {
		return parseManageBDE(out, true)
	}
	return unknownDeviceEncryption()
}

func collectHardwareSecurity() shared.HardwareSecurityInfo {
	var hw shared.HardwareSecurityInfo
	hw.SecureBootStatus = collectSecureBoot()
	out, err := windowsRunPowerShell(
		"Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop | Select-Object IsEnabled_InitialValue,SpecVersion | ConvertTo-Json -Compress")
	hw.TPMStatus, hw.TPMVersion = windowsTPM(out, err == nil)
	return hw
}

func collectIdentityAccessControl(guards guardStates, updates missingUpdatesResult) shared.IdentityAccessControlInfo {
	var id shared.IdentityAccessControlInfo

	id.WindowsHelloStatus = collectWindowsHello()
	id.CredentialGuardStatus = guards.credentialGuard
	id.DeviceGuardStatus = guards.deviceGuard

	const uacPolicy = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	id.UACStatus = uacStatus(
		regInt(registry.LOCAL_MACHINE, uacPolicy, "EnableLUA"),
		regInt(registry.LOCAL_MACHINE, uacPolicy, "ConsentPromptBehaviorAdmin"))

	// A failed search leaves the count out: the console takes any number as
	// proof that the check ran (#713).
	if updates.ok {
		id.CriticalKBsMissing = shared.Int(updates.critical)
	}
	id.PatchComplianceStatus = patchCompliance(id.CriticalKBsMissing)

	return id
}

// missingUpdatesResult is one Windows Update search, shared by
// critical_kbs_missing and patching.missing_updates so the slow search runs
// once per collection. ok is false when the search failed.
type missingUpdatesResult struct {
	updates  []shared.MissingUpdate
	critical int
	ok       bool
}

// windowsNonPatchKBs are the Defender definition and platform updates and
// the malicious software removal tool. They install daily or monthly, aren't
// OS patches, and would make a machine look freshly patched (or churn the
// missing-updates list), so the patching probes skip them.
const windowsNonPatchKBs = `KB2267602|KB4052623|KB890830|KB915597`

// missingUpdatesScript lists software updates that are not installed,
// except windowsNonPatchKBs. An update counts as critical when it is in the
// Security Updates or Critical Updates category, matched by category ID
// because the names are localised.
const missingUpdatesScript = `$r = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'"); ` +
	`$list = foreach ($u in $r.Updates) { if ($u.Title -match '` + windowsNonPatchKBs + `') { continue }; ` +
	`$kb = @($u.KBArticleIDs) | Select-Object -First 1; ` +
	`[pscustomobject]@{ Id = $(if ($kb) { 'KB' + $kb } else { $u.Identity.UpdateID }); Title = $u.Title; ` +
	`Critical = [bool]($u.Categories | Where-Object { $_.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441' -or $_.CategoryID -eq 'e6cf1350-c01b-414d-a61f-263d14d133b4' }) } }; ` +
	`ConvertTo-Json -InputObject @($list) -Compress`

// searchMissingUpdates queries the Windows Update Agent for updates that are
// not installed.
func searchMissingUpdates() missingUpdatesResult {
	out, err := windowsRunPowerShell(missingUpdatesScript)
	if err != nil {
		return missingUpdatesResult{}
	}
	updates, critical, ok := parseWindowsMissingUpdates(out)
	return missingUpdatesResult{updates: updates, critical: critical, ok: ok}
}

// missingUpdatesTTL is how long a successful Windows Update search is reused
// (#680). The search takes 20-30 s (it may ask Windows Update), installed
// updates change slowly, and the agent-info upload runs every 5 minutes.
// A pending reboot and the last install time are still read each time.
const missingUpdatesTTL = time.Hour

var (
	searchMissingUpdatesFn = searchMissingUpdates

	updatesMu     sync.Mutex
	updatesCached missingUpdatesResult
	updatesAt     time.Time
)

// cachedMissingUpdates returns the last successful search while it is
// younger than missingUpdatesTTL, and searches otherwise. A failed search is
// not kept, so the next collection tries again. The lock is held during the
// search: a second caller waits for it instead of starting another one.
func cachedMissingUpdates() missingUpdatesResult {
	updatesMu.Lock()
	defer updatesMu.Unlock()
	if !updatesCached.ok || time.Since(updatesAt) >= missingUpdatesTTL {
		r := searchMissingUpdatesFn()
		if !r.ok {
			return r
		}
		updatesCached, updatesAt = r, time.Now()
	}
	r := updatesCached
	r.updates = slices.Clone(r.updates)
	return r
}

func queryRegistry(keyPath, valueName string) string {
	out, err := windowsRunCommand("reg", "query", keyPath, "/v", valueName)
	if err != nil {
		return ""
	}
	return out
}

// collectUSBMassStorage reports whether USB mass storage is blocked. Two
// mechanisms block it: the removable storage "All Removable Storage classes:
// Deny all access" policy (Group Policy, or the MDM ADMX
// RemovableStorageClasses_DenyAll_Access_2 the console sets), which lands as
// RemovableStorageDevices Deny_All = 1, and the USBSTOR driver's service
// Start = 4 (SERVICE_DISABLED). Either one is "disabled" (#653).
func collectUSBMassStorage() string {
	denyAll := parseRegDWORD(
		queryRegistry(`HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`, "Deny_All"),
		"Deny_All")
	start := parseRegDWORD(
		queryRegistry(`HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR`, "Start"),
		"Start")
	return usbStorageState(denyAll, start)
}

// usbStorageState combines the RemovableStorageDevices Deny_All policy and
// the USBSTOR Start value (-1 when either is absent, as parseRegDWORD
// returns). Deny_All = 1 blocks every removable storage class whatever
// USBSTOR's Start is; otherwise Start decides.
func usbStorageState(denyAll, start int) string {
	if denyAll == 1 {
		return "disabled"
	}
	return usbStorStartToState(start)
}

// usbStorStartToState maps a USBSTOR service Start DWORD value to a state string.
// Start=4 is SERVICE_DISABLED; 0–3 are boot/system/auto/demand (all permit the driver to load).
// parseRegDWORD returns -1 when the value is absent; any other unexpected value → "unknown".
func usbStorStartToState(v int) string {
	switch v {
	case 4:
		return "disabled"
	case 0, 1, 2, 3:
		return "enabled"
	default:
		return "unknown"
	}
}

// collectAV queries Windows Security Center 2 for registered antivirus products.
func collectAV() []shared.AntivirusProduct {
	output, err := windowsRunPowerShell(
		"Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,productState | ConvertTo-Json -Compress")
	if err != nil || strings.TrimSpace(output) == "" {
		return nil
	}
	return parseAVProductsJSON(output)
}

// parseAVProductsJSON decodes ConvertTo-Json output from the SecurityCenter2 query.
// PowerShell returns a JSON object when there is exactly one product, or an array for multiple.
func parseAVProductsJSON(output string) []shared.AntivirusProduct {
	raw := decodeAVProductsJSON(strings.TrimSpace(output))

	var products []shared.AntivirusProduct
	for _, item := range raw {
		name, _ := item["displayName"].(string)
		if name == "" {
			continue
		}
		var state float64
		if v, ok := item["productState"].(float64); ok {
			state = v
		}
		enabled, upToDate := avProductStateFlags(int(state))
		products = append(products, shared.AntivirusProduct{
			Name:     strings.TrimSpace(name),
			Enabled:  enabled,
			UpToDate: upToDate,
			Source:   "SecurityCenter2",
		})
	}
	return products
}

// decodeAVProductsJSON normalizes ConvertTo-Json output into a slice of raw
// objects. PowerShell emits a bare JSON object when there is exactly one
// product, or an array when there are multiple; either shape is accepted.
func decodeAVProductsJSON(output string) []map[string]interface{} {
	return decodePSObjects(output)
}

// avProductStateFlags decodes the SecurityCenter2 productState bitmask:
//
//	bits 12-15 (masked): 1 = protection enabled
//	bits  4-7  (masked): 0 = definitions up-to-date
func avProductStateFlags(productState int) (enabled, upToDate string) {
	enabled = "unknown"
	upToDate = "unknown"
	if productState <= 0 {
		return enabled, upToDate
	}
	if (productState>>12)&0x0F == 1 {
		enabled = "enabled"
	} else {
		enabled = "disabled"
	}
	if (productState>>4)&0x0F == 0 {
		upToDate = "yes"
	} else {
		upToDate = "no"
	}
	return enabled, upToDate
}

// collectFirewallProfiles parses netsh output for Domain/Private/Public profile states.
func collectFirewallProfiles() []shared.FirewallProfile {
	output, err := windowsRunCommand("netsh", "advfirewall", "show", "allprofiles", "state")
	if err != nil {
		return nil
	}
	return parseNetshFirewall(output)
}

// parseNetshFirewall extracts firewall profile states from netsh advfirewall output.
// Example line sequence: "Domain Profile Settings:\n...\nState  ON\n"
func parseNetshFirewall(output string) []shared.FirewallProfile {
	var profiles []shared.FirewallProfile
	var current string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasSuffix(line, "Profile Settings:") {
			current = strings.TrimSuffix(line, " Profile Settings:")
		} else if strings.HasPrefix(strings.ToLower(line), "state") && current != "" {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				enabled := strings.EqualFold(parts[len(parts)-1], "ON")
				profiles = append(profiles, shared.FirewallProfile{
					Name:    current,
					Enabled: enabled,
				})
				current = ""
			}
		}
	}
	return profiles
}

// collectCoreIsolation reports whether VBS, memory integrity (HVCI) and
// Credential Guard are running, from Win32_DeviceGuard (#656). The registry
// configuration keys are only the fallback when that query fails: the
// Windows Security memory integrity switch doesn't set
// EnableVirtualizationBasedSecurity, Credential Guard turned on by
// LsaCfgFlags or by default doesn't set its Scenarios key, and a configured
// feature may still fail to start.
func collectCoreIsolation() (shared.CoreIsolationInfo, guardStates) {
	if ci, ok := readDeviceGuard(); ok {
		return ci, guardStates{credentialGuard: onOff(ci.CredentialGuardEnabled), deviceGuard: onOff(ci.VBSEnabled)}
	}
	const deviceGuard = `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`
	read := func(key, name string) int { return parseRegDWORD(queryRegistry(key, name), name) }
	hvci := read(deviceGuard+`\Scenarios\HypervisorEnforcedCodeIntegrity`, "Enabled")
	vbs := read(deviceGuard, "EnableVirtualizationBasedSecurity")
	credGuard := read(deviceGuard+`\Scenarios\CredentialGuard`, "Enabled")
	return shared.CoreIsolationInfo{
		MemoryIntegrityEnabled: hvci == 1,
		VBSEnabled:             vbs == 1,
		CredentialGuardEnabled: credGuard == 1,
	}, guardStates{
		credentialGuard: registrySwitch(credGuard),
		deviceGuard:     registrySwitch(vbs),
	}
}

// guardStates are the Credential Guard and Device Guard (VBS) states of the
// identity summary: "Unknown" when Win32_DeviceGuard can't be queried and the
// registry doesn't configure them either.
type guardStates struct {
	credentialGuard string
	deviceGuard     string
}

// parseRegDWORD extracts the integer value of a REG_DWORD entry from reg query output.
// Expected format: "    ValueName    REG_DWORD    0x1"
func parseRegDWORD(output, valueName string) int {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(strings.ToLower(line), strings.ToLower(valueName)) {
			continue
		}
		parts := strings.Fields(line)
		for i, p := range parts {
			if strings.EqualFold(p, "REG_DWORD") && i+1 < len(parts) {
				var n int
				if _, err := fmt.Sscanf(parts[i+1], "0x%x", &n); err == nil {
					return n
				}
				if _, err := fmt.Sscanf(parts[i+1], "%d", &n); err == nil {
					return n
				}
			}
		}
	}
	return -1
}

// collectSecureBoot reads the UEFI Secure Boot state from the registry.
func collectSecureBoot() string {
	output, err := windowsRunCommand("reg", "query",
		`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`,
		"/v", "UEFISecureBootEnabled")
	if err != nil {
		return "unknown"
	}
	switch parseRegDWORD(output, "UEFISecureBootEnabled") {
	case 1:
		return "enabled"
	case 0:
		return "disabled"
	default:
		return "unknown"
	}
}
