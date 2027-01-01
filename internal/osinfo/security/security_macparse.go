package security

// Parsers for the macOS security collectors. No OS suffix so they are tested
// everywhere (#734); security_darwin.go reads the raw values.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

// newerVersion reports whether dotted version a is higher than b. An empty or
// malformed a never is; any well-formed a is newer than "".
func newerVersion(a, b string) bool {
	if a == "" {
		return false
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		x, y := -1, -1
		if i < len(as) {
			var err error
			if x, err = strconv.Atoi(as[i]); err != nil {
				return false
			}
		}
		if i < len(bs) {
			if n, err := strconv.Atoi(bs[i]); err == nil {
				y = n
			}
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// installHistory maps "name version" to when it was last installed.
type installHistory map[string]time.Time

// parseInstallHistory reads /Library/Receipts/InstallHistory.plist, the list
// behind `system_profiler SPInstallHistoryDataType`.
func parseInstallHistory(plist any) installHistory {
	h := installHistory{}
	entries, _ := plist.([]any)
	for _, e := range entries {
		item, _ := e.(map[string]any)
		name, _ := item["displayName"].(string)
		version, _ := item["displayVersion"].(string)
		at, ok := item["date"].(time.Time)
		if name == "" || version == "" || !ok {
			continue
		}
		if key := name + " " + version; at.After(h[key]) {
			h[key] = at
		}
	}
	return h
}

// installedAt is when that version was installed, ISO 8601 UTC; "" when the
// history doesn't have it.
func (h installHistory) installedAt(name, version string) string {
	at, ok := h[name+" "+version]
	if !ok {
		return ""
	}
	return shared.ISOTime(at)
}

// parseMRTLog reports the time of the last line of MRT.log and whether it
// says something was removed. Anything else doesn't mean the Mac is clean.
func parseMRTLog(content string) *shared.SecurityScanInfo {
	scan := &shared.SecurityScanInfo{LastScanTime: stateUnknown, ScanType: stateUnknown, ScanResult: stateUnknown}
	lines := strings.Split(content, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			parseMRTLogLine(line, scan)
			break
		}
	}
	return scan
}

// parseMRTLogLine extracts the timestamp from an MRT.log line and flags a
// threat when the line reports a removal.
func parseMRTLogLine(line string, scan *shared.SecurityScanInfo) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) >= 2 {
		scan.LastScanTime = parts[0] + " " + parts[1]
	}
	if strings.Contains(strings.ToLower(line), "removing") || strings.Contains(strings.ToLower(line), "removed") {
		scan.ScanResult = "Threats Detected"
		scan.RecentThreats = append(scan.RecentThreats, shared.ThreatDetails{
			ThreatName:    "Malware",
			Severity:      "High",
			FilePath:      "Check /var/log/MRT.log",
			ActionTaken:   "Removed",
			DetectionTime: scan.LastScanTime,
		})
	}
}

// parseFileVaultStatus parses `fdesetup status` ("FileVault is On.").
func parseFileVaultStatus(out string) shared.DeviceEncryptionInfo {
	enc := unknownDeviceEncryption()
	switch lower := strings.ToLower(out); {
	case strings.Contains(lower, "filevault is on"):
		enc.EncryptionProvider, enc.EncryptionStatus, enc.ProtectionStatus = "FileVault", "Encrypted", "Enabled"
	case strings.Contains(lower, "filevault is off"):
		enc.EncryptionProvider, enc.EncryptionStatus, enc.ProtectionStatus = "None", "Unencrypted", "Disabled"
	}
	return enc
}

// parseMacHardware reads `system_profiler SPHardwareDataType`: whether the
// chip is Apple's, and the Activation Lock state.
func parseMacHardware(out string) (appleSilicon bool, activationLock string) {
	lower := strings.ToLower(out)
	appleSilicon = strings.Contains(lower, "apple silicon") || strings.Contains(lower, "apple m")
	activationLock = stateUnknown
	for _, line := range strings.Split(out, "\n") {
		if _, v, ok := strings.Cut(line, "Activation Lock Status:"); ok && strings.TrimSpace(v) != "" {
			activationLock = strings.TrimSpace(v)
		}
	}
	return appleSilicon, activationLock
}

// softwareUpdateList is what `softwareupdate -l` listed; ok is false when it
// failed or printed neither updates nor that there are none.
type softwareUpdateList struct {
	out string
	ok  bool
}

func parseSoftwareUpdates(out string) softwareUpdateList {
	lower := strings.ToLower(out)
	return softwareUpdateList{out: out, ok: strings.Contains(lower, "no new software available") ||
		strings.Contains(lower, "software update found") || strings.Contains(lower, "* label:")}
}

// apply sets the patch fields of id from the Software Update list; they are
// "Unknown" when the check failed (#713). Only mark Non-Compliant when a
// security-labelled update is listed. "Recommended" and "restart" appear in
// ordinary updates and must not trigger a false Non-Compliant result.
func (l softwareUpdateList) apply(id *shared.IdentityAccessControlInfo) {
	if !l.ok {
		id.PatchComplianceStatus = stateUnknown
		id.RapidSecurityResponses = stateUnknown
		return
	}
	id.PatchComplianceStatus = "Compliant"
	id.RapidSecurityResponses = "Up to Date"
	lower := strings.ToLower(l.out)
	if strings.Contains(lower, "security") {
		id.PatchComplianceStatus = "Non-Compliant"
		// Only flag RSR as out of date for actual Rapid Security Responses.
		if strings.Contains(lower, "rapid security") || strings.Contains(lower, "security response") {
			id.RapidSecurityResponses = "Out of Date"
		}
	}
}

// colonValues yields the trimmed, lower-cased key and value of every
// "key: value" line in out, splitting at the last colon.
func colonValues(out string, fn func(key, value string)) {
	for _, line := range strings.Split(out, "\n") {
		i := strings.LastIndex(line, ":")
		if i < 0 {
			continue
		}
		fn(strings.ToLower(strings.TrimSpace(line[:i])), strings.ToLower(strings.TrimSpace(line[i+1:])))
	}
}

// parseTouchIDStatus parses `bioutil -read -system`, whose lines are
// numeric flags such as "Touch ID for unlock: 1" (Sequoia and later:
// "Biometrics for unlock: 1"). Touch ID counts as enabled when unlock is 1
// and the functionality flag, if present, is not 0; without either flag the
// state is unknown.
func parseTouchIDStatus(out string) string {
	unlock, functionality := "", ""
	colonValues(out, func(key, value string) {
		switch {
		case strings.HasSuffix(key, "for unlock"):
			unlock = value
		case strings.HasSuffix(key, "functionality"):
			functionality = value
		}
	})
	switch {
	case unlock == "0" || functionality == "0":
		return "Disabled"
	case unlock == "1":
		return "Enabled"
	}
	return stateUnknown
}

// parseBootstrapToken parses `profiles status -type bootstraptoken`, e.g.
// "profiles: Bootstrap Token escrowed to server: YES". Server support alone
// ("supported on server: YES") does not mean a token was escrowed.
func parseBootstrapToken(out string) string {
	state := stateUnknown
	colonValues(out, func(key, value string) {
		if !strings.Contains(key, "escrowed") {
			return
		}
		switch {
		case value == "yes":
			state = "Enabled"
		case value == "no" && state == stateUnknown:
			state = "Disabled"
		}
	})
	return state
}

// parseSecureTokenStatus parses `sysadminctl -secureTokenStatus <user>`,
// e.g. "... sysadminctl[812:10422] Secure token is ENABLED for user alice".
func parseSecureTokenStatus(out string) string {
	lower := strings.ToLower(out)
	switch {
	case strings.Contains(lower, "is enabled"):
		return "Enabled"
	case strings.Contains(lower, "is disabled"):
		return "Disabled"
	}
	return stateUnknown
}

// parseSocketFilterState parses `socketfilterfw --getglobalstate`. The
// firewall is on in state 1 ("Firewall is enabled.") and state 2 ("Firewall
// is blocking all non-essential incoming connections."), which doesn't say
// "enabled".
func parseSocketFilterState(out string) (enabled, ok bool) {
	lower := strings.ToLower(out)
	switch {
	case strings.Contains(lower, "enabled"), strings.Contains(lower, "state = 1"), strings.Contains(lower, "state = 2"):
		return true, true
	case strings.Contains(lower, "disabled"), strings.Contains(lower, "state = 0"):
		return false, true
	}
	return false, false
}

// parseCsrutilStatus parses `csrutil status`.
func parseCsrutilStatus(out string) string {
	lower := strings.ToLower(out)
	if strings.Contains(lower, "enabled") {
		return "enabled"
	}
	if strings.Contains(lower, "disabled") {
		return "disabled"
	}
	return "unknown"
}

// parseMacSecureBoot parses `system_profiler SPiBridgeDataType`. On T2 and
// Apple Silicon, Secure Boot is always present; the active security policy
// ("Full Security", "Reduced Security", "No Security") determines enforcement.
func parseMacSecureBoot(out string) string {
	lower := strings.ToLower(out)
	if strings.Contains(lower, "no security") {
		return "disabled"
	}
	if strings.Contains(lower, "full security") || strings.Contains(lower, "reduced security") {
		return "enabled"
	}
	// T2/Apple Silicon detected but security policy not explicitly stated.
	if strings.Contains(lower, "bridge os") || strings.Contains(lower, "apple t") {
		return "enabled"
	}
	return "unknown"
}

// autoMasterUSBMarker is the line the console's usb-storage-disable script
// appends to /etc/auto_master; usb-storage-enable removes it.
const autoMasterUSBMarker = "# SentinelOps: USB mass storage disabled"

// autoMasterBlocksUSB reports whether the auto_master content holds the
// usb-storage-disable marker on a line of its own.
func autoMasterBlocksUSB(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == autoMasterUSBMarker {
			return true
		}
	}
	return false
}

// parseAllowUSBRestrictedJSON extracts the allowUSBRestricted bool from a JSON
// string produced by plutil. Returns "enabled", "disabled", or "" if the key is
// absent or the input is not valid JSON.
func parseAllowUSBRestrictedJSON(jsonStr string) string {
	var prefs map[string]interface{}
	if json.Unmarshal([]byte(jsonStr), &prefs) != nil {
		return ""
	}
	allowed, ok := prefs["allowUSBRestricted"].(bool)
	switch {
	case !ok:
		return ""
	case allowed:
		return "enabled"
	default:
		return "disabled"
	}
}
