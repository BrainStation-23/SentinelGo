package security

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"

	"sentinelgo/internal/osinfo/shared"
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
		{"core_isolation", func() { coreIsolation = collectCoreIsolation() }},
		{"secure_boot", func() { secureBoot = collectSecureBoot() }},
		{"listening_ports", func() { ports = collectListeningPorts() }},
		{"usb_storage", func() { usb = collectUSBMassStorage() }},
		{"edr", func() { edrXdr = collectEDRInfo() }},
	}, comp.checks()...)...)

	fwEnabled := false
	for _, p := range profiles {
		if p.Enabled {
			fwEnabled = true
			break
		}
	}

	fwSec := collectFirewallSecurity(profiles)
	fwCheck := constantCheck(firewallUnknown)
	if fwOK {
		fwCheck = fw.checker(systemInterfaceIndex)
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
	idAccess := collectIdentityAccessControl(coreIsolation, updates)
	netExposure := analyzeNetworkExposure(ports, fwCheck)

	posture := generatePostureSummary(fwSec, avProtection, edrXdr, devEnc, hwSec, idAccess, netExposure)

	info := shared.SecurityInfo{
		AntivirusProducts:     avProducts,
		FirewallEnabled:       fwEnabled,
		FirewallProfiles:      profiles,
		CoreIsolation:         coreIsolation,
		SecureBootEnabled:     secureBoot,
		ListeningPorts:        uploadedListeningPorts(ports),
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
	output, err := shared.RunPowerShell(
		"Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureLastUpdated,LastQuickScanTime,LastFullScanTime | ConvertTo-Json -Compress")
	if err != nil {
		return nil
	}
	var details shared.WindowsDefenderDetails
	var raw map[string]interface{}
	if json.Unmarshal([]byte(strings.TrimSpace(output)), &raw) != nil {
		return &details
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
	tamper, _ := raw["IsTamperProtected"].(bool)
	details.RealTimeProtectionEnabled = rtEnabled
	details.TamperProtectionEnabled = tamper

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
// or passive) Controlled folder access stays off with no mode, and the ASR
// count falls back to the Group Policy registry key.
func applyDefenderPreferences(details *shared.WindowsDefenderDetails) {
	output, err := shared.RunPowerShell(mpPreferenceScript)
	pref, ok := mpPreference{}, false
	if err == nil {
		pref, ok = parseMpPreference(output)
	}
	if !ok {
		details.ASRRulesCount = countASRRegistryBlock(queryASRPolicyRules())
		return
	}
	details.ControlledFolderAccessMode = pref.cfaMode
	details.ControlledFolderAccess = controlledFolderAccessOn(pref.cfaMode)
	details.ASRRulesCount = pref.asrBlock
	details.ASRRulesAuditCount = pref.asrAudit
	details.ASRRulesWarnCount = pref.asrWarn
}

// queryASRPolicyRules lists the Group Policy ASR rule values; "" on error.
func queryASRPolicyRules() string {
	out, err := shared.RunCommand("reg", "query", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`)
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
	var scan shared.SecurityScanInfo
	scan.LastScanTime = "Unknown"
	scan.ScanType = "Unknown"
	scan.ScanResult = "Clean"

	applyDefenderScanTimes(&scan, raw)
	scan.RecentThreats = collectRecentThreats(&scan)

	return &scan
}

// applyDefenderScanTimes prefers the last full scan time, falling back to the
// last quick scan time; "1601" marks .NET's zero DateTime, meaning no scan
// has run yet.
func applyDefenderScanTimes(scan *shared.SecurityScanInfo, raw map[string]interface{}) {
	lastQuick, _ := raw["LastQuickScanTime"].(string)
	lastFull, _ := raw["LastFullScanTime"].(string)

	if lastFull != "" && !strings.Contains(lastFull, "1601") {
		scan.LastScanTime = lastFull
		scan.ScanType = "Full Scan"
	} else if lastQuick != "" && !strings.Contains(lastQuick, "1601") {
		scan.LastScanTime = lastQuick
		scan.ScanType = "Quick Scan"
	}
}

// collectRecentThreats queries recently detected Defender threats and marks
// scan.ScanResult when any are found.
func collectRecentThreats(scan *shared.SecurityScanInfo) []shared.ThreatDetails {
	threatsOutput, threatsErr := shared.RunPowerShell(
		"Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpThreatDetection | Select-Object ThreatName,SeverityID,InitialDetectionTime,ActionID | ConvertTo-Json -Compress")
	if threatsErr != nil || strings.TrimSpace(threatsOutput) == "" {
		return nil
	}

	var threats []shared.ThreatDetails
	for _, rt := range decodeAVProductsJSON(threatsOutput) {
		threat, ok := buildThreatDetails(rt)
		if !ok {
			continue
		}
		threats = append(threats, threat)
		scan.ScanResult = "Threats Detected"
	}
	return threats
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

func queryServiceStatus(svcName string) (exists bool, status string, startup string) {
	out, err := shared.RunCommand("sc.exe", "query", svcName)
	if err != nil {
		return false, "Stopped", "Disabled"
	}
	exists = true
	status = "Unknown"
	if strings.Contains(out, "RUNNING") {
		status = "Running"
	} else if strings.Contains(out, "STOPPED") {
		status = "Stopped"
	}

	qcOut, qcErr := shared.RunCommand("sc.exe", "qc", svcName)
	startup = "Auto"
	if qcErr == nil {
		if strings.Contains(qcOut, "DISABLED") {
			startup = "Disabled"
		} else if strings.Contains(qcOut, "DEMAND_START") {
			startup = "Manual"
		}
	}
	return exists, status, startup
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
		{"Sense", "Microsoft Defender for Endpoint", "Microsoft"},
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
			vOut, vErr := shared.RunCommand("reg", "query", `HKLM\SOFTWARE\CrowdStrike\Falcon`, "/v", "version")
			if vErr == nil {
				parsedVer := parseRegSZ(vOut, "version")
				if parsedVer != "" {
					agent.AgentVersion = parsedVer
				}
			}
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
	var enc shared.DeviceEncryptionInfo
	enc.EncryptionProvider = "None"
	enc.EncryptionStatus = "Unencrypted"
	enc.ProtectionStatus = "Disabled"
	enc.RecoveryKeyBackupStatus = "Unknown"

	output, err := shared.RunCommand("manage-bde", "-status", "C:")
	if err != nil {
		output, err = shared.RunCommand("manage-bde", "-status")
	}
	if err == nil {
		lower := strings.ToLower(output)
		if strings.Contains(lower, "bitlocker version") {
			enc.EncryptionProvider = "BitLocker"
		}
		if strings.Contains(lower, "percentage encrypted: 100") || strings.Contains(lower, "fully encrypted") {
			enc.EncryptionStatus = "Encrypted"
		} else if strings.Contains(lower, "percentage encrypted:") {
			enc.EncryptionStatus = "Partially Encrypted"
		}
		if strings.Contains(lower, "protection on") {
			enc.ProtectionStatus = "Enabled"
		} else if strings.Contains(lower, "protection off") {
			enc.ProtectionStatus = "Disabled"
		}

		fveOut, fveErr := shared.RunCommand("reg", "query", `HKLM\SOFTWARE\Policies\Microsoft\FVE`)
		if fveErr == nil {
			if strings.Contains(fveOut, "RequireBackupToADDS") || strings.Contains(fveOut, "BackupToAAD") {
				enc.RecoveryKeyBackupStatus = "Backed Up"
			}
		}
	}
	return enc
}

func collectHardwareSecurity() shared.HardwareSecurityInfo {
	var hw shared.HardwareSecurityInfo
	hw.SecureBootStatus = collectSecureBoot()

	tpmOut, err := shared.RunPowerShell(
		"Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftTpm -ClassName Win32_Tpm | Select-Object IsEnabled_InitialValue,SpecVersion | ConvertTo-Json -Compress")
	hw.TPMStatus = "Unsupported"
	hw.TPMVersion = "None"
	if err == nil && strings.TrimSpace(tpmOut) != "" {
		var raw map[string]interface{}
		if json.Unmarshal([]byte(strings.TrimSpace(tpmOut)), &raw) == nil {
			hw.TPMStatus = "Disabled"
			enabled, _ := raw["IsEnabled_InitialValue"].(bool)
			if enabled {
				hw.TPMStatus = "Enabled"
			}
			ver, _ := raw["SpecVersion"].(string)
			if ver != "" {
				parts := strings.Split(ver, ",")
				hw.TPMVersion = strings.TrimSpace(parts[0])
			}
		}
	}
	return hw
}

func collectIdentityAccessControl(core shared.CoreIsolationInfo, updates missingUpdatesResult) shared.IdentityAccessControlInfo {
	var id shared.IdentityAccessControlInfo

	id.WindowsHelloStatus = collectWindowsHello()

	id.CredentialGuardStatus = "Disabled"
	if core.CredentialGuardEnabled {
		id.CredentialGuardStatus = "Enabled"
	}

	id.DeviceGuardStatus = "Disabled"
	if core.VBSEnabled {
		id.DeviceGuardStatus = "Enabled"
	}

	const uacPolicy = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	id.UACStatus = uacStatus(
		regInt(registry.LOCAL_MACHINE, uacPolicy, "EnableLUA"),
		regInt(registry.LOCAL_MACHINE, uacPolicy, "ConsentPromptBehaviorAdmin"))

	id.PatchComplianceStatus = "Compliant"
	id.CriticalKBsMissing = 0
	if updates.ok {
		id.CriticalKBsMissing = updates.critical
		if updates.critical > 0 {
			id.PatchComplianceStatus = "Non-Compliant"
		}
	}

	return id
}

// uacStatus maps EnableLUA and ConsentPromptBehaviorAdmin (-1 when absent)
// to the reported UAC state. UAC is off when EnableLUA isn't 1. The slider's
// "Never notify" notch leaves EnableLUA = 1 but sets
// ConsentPromptBehaviorAdmin = 0, so admin apps elevate silently: that is
// reported as Disabled too (#654). A missing ConsentPromptBehaviorAdmin is
// Windows' default, 5 (prompt for consent).
func uacStatus(enableLUA, consentAdmin int) string {
	if enableLUA != 1 || consentAdmin == 0 {
		return "Disabled"
	}
	return "Enabled"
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
	out, err := shared.RunPowerShell(missingUpdatesScript)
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
	out, err := shared.RunCommand("reg", "query", keyPath, "/v", valueName)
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
	output, err := shared.RunPowerShell(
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
	output, err := shared.RunCommand("netsh", "advfirewall", "show", "allprofiles", "state")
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
func collectCoreIsolation() shared.CoreIsolationInfo {
	if ci, ok := readDeviceGuard(); ok {
		return ci
	}
	return shared.CoreIsolationInfo{
		MemoryIntegrityEnabled: queryRegistryBool(
			`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`,
			"Enabled"),
		VBSEnabled: queryRegistryBool(
			`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`,
			"EnableVirtualizationBasedSecurity"),
		CredentialGuardEnabled: queryRegistryBool(
			`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard`,
			"Enabled"),
	}
}

// queryRegistryBool returns true when the named DWORD registry value equals 1.
func queryRegistryBool(keyPath, valueName string) bool {
	output, err := shared.RunCommand("reg", "query", keyPath, "/v", valueName)
	if err != nil {
		return false
	}
	return parseRegDWORD(output, valueName) == 1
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
	output, err := shared.RunCommand("reg", "query",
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
