package security

import (
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// installHistoryFixture is cut from a real /Library/Receipts/InstallHistory.plist.
const installHistoryFixture = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
<dict><key>contentType</key><string>config-data</string><key>date</key><date>2026-11-21T12:46:03Z</date>
<key>displayName</key><string>XProtectPayloads</string><key>displayVersion</key><string>171</string>
<key>packageIdentifiers</key><array><string>com.apple.pkg.XProtectPayloads_10_15.16U4464</string></array></dict>
<dict><key>date</key><date>2026-11-21T12:45:11Z</date>
<key>displayName</key><string>XProtectPlistConfigData</string><key>displayVersion</key><string>5377</string></dict>
<dict><key>date</key><date>2026-12-18T11:11:42Z</date>
<key>displayName</key><string>XProtectPlistConfigData</string><key>displayVersion</key><string>5380</string></dict>
<dict><key>date</key><date>2026-12-19T12:05:09Z</date>
<key>displayName</key><string>Microsoft OneDrive</string><key>displayVersion</key><string></string></dict>
</array></plist>`

func TestParseInstallHistory(t *testing.T) {
	plist, err := shared.DecodePlistXML([]byte(installHistoryFixture))
	if err != nil {
		t.Fatal(err)
	}
	h := parseInstallHistory(plist)
	if got := h.installedAt("XProtectPlistConfigData", "5380"); got != "2026-12-18T11:11:42Z" {
		t.Errorf("5380 installed at %q", got)
	}
	if got := h.installedAt("XProtectPlistConfigData", "5381"); got != "" {
		t.Errorf("a version that isn't listed has date %q", got)
	}
	if got := parseInstallHistory(nil).installedAt("XProtectPlistConfigData", "5380"); got != "" {
		t.Errorf("no history gave %q", got)
	}
}

func TestNewerVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"5380", "5377", true}, {"5377", "5380", false}, {"5380", "5380", false}, {"10000", "9999", true},
		{"1.93", "1.9", true}, {"1.93.1", "1.93", true}, {"1", "", true}, {"", "", false}, {"beta", "", false},
	}
	for _, c := range cases {
		if got := newerVersion(c.a, c.b); got != c.want {
			t.Errorf("newerVersion(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseMRTLog(t *testing.T) {
	cases := []struct {
		name, log string
		want      shared.SecurityScanInfo
	}{
		{"empty log", "", shared.SecurityScanInfo{LastScanTime: "Unknown", ScanType: "Unknown", ScanResult: "Unknown"}},
		{"a finished scan isn't called clean", "2024-01-01 10:00:00 MRT removed OSX.Old\n2024-01-02 11:22:33 MRT finished scan\n\n   \n",
			shared.SecurityScanInfo{LastScanTime: "2024-01-02 11:22:33", ScanType: "Unknown", ScanResult: "Unknown"}},
		{"threat removed on last line", "2024-03-04 05:00:00 MRT started\n2024-03-04 05:06:07 Removing OSX.Foo from /tmp/x\n",
			shared.SecurityScanInfo{LastScanTime: "2024-03-04 05:06:07", ScanType: "Unknown", ScanResult: "Threats Detected",
				RecentThreats: []shared.ThreatDetails{{ThreatName: "Malware", Severity: "High", FilePath: "Check /var/log/MRT.log",
					ActionTaken: "Removed", DetectionTime: "2024-03-04 05:06:07"}}}},
		{"no timestamp", "REMOVED", shared.SecurityScanInfo{LastScanTime: "Unknown", ScanType: "Unknown", ScanResult: "Threats Detected",
			RecentThreats: []shared.ThreatDetails{{ThreatName: "Malware", Severity: "High", FilePath: "Check /var/log/MRT.log",
				ActionTaken: "Removed", DetectionTime: "Unknown"}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseMRTLog(c.log); !reflect.DeepEqual(*got, c.want) {
				t.Errorf("got  %+v\nwant %+v", *got, c.want)
			}
		})
	}
}

// The command parsers' answers for on, off and unrecognised output.
func TestMacStateParsers(t *testing.T) {
	encryption := func(out string) string { return parseFileVaultStatus(out).EncryptionStatus }
	patches := func(out string) string {
		var id shared.IdentityAccessControlInfo
		parseSoftwareUpdates(out).apply(&id)
		return id.PatchComplianceStatus + "/" + id.RapidSecurityResponses
	}
	firewall := func(out string) string {
		on, ok := parseSocketFilterState(out)
		if !ok {
			return "Unknown"
		}
		return onOff(on)
	}
	enclave := func(out string) string {
		silicon, lock := parseMacHardware(out)
		return onOff(silicon) + "/" + lock
	}
	cases := []struct {
		name  string
		parse func(string) string
		out   string
		want  string
	}{
		{"FileVault on", encryption, "FileVault is On.\n", "Encrypted"},
		{"FileVault off", encryption, "FileVault is Off.\n", "Unencrypted"},
		{"FileVault error", encryption, "fdesetup: device query error\n", "Unknown"},
		{"no updates", patches, "Software Update Tool\n\nFinding available software\nNo new software available.\n", "Compliant/Up to Date"},
		{"other update", patches, "Software Update found the following new or updated software:\n* Label: Safari17.4\n", "Compliant/Up to Date"},
		{"security update", patches, "* Label: Security Update 2026-004\n", "Non-Compliant/Up to Date"},
		{"rapid response", patches, "* Label: x\n\tTitle: Rapid Security Response\n", "Non-Compliant/Out of Date"},
		{"update server unreachable", patches, "Can't connect to the Apple Software Update server.\n", "Unknown/Unknown"},
		{"firewall on", firewall, "Firewall is enabled. (State = 1)", "Enabled"},
		{"firewall off", firewall, "Firewall is disabled. (State = 0)", "Disabled"},
		{"firewall error", firewall, "permission denied", "Unknown"},
		{"Apple Silicon", enclave, "Chip: Apple M4\n Activation Lock Status: Disabled\n", "Enabled/Disabled"},
		{"Intel", enclave, "Processor Name: Intel Core i5\n", "Disabled/Unknown"},
		{"Touch ID on", parseTouchIDStatus, "Touch ID functionality: 1\nTouch ID for unlock: 1\n", "Enabled"},
		{"Touch ID off", parseTouchIDStatus, "Biometrics functionality: 1\nBiometrics for unlock: 0\n", "Disabled"},
		{"Touch ID error", parseTouchIDStatus, "Operation not permitted\n", "Unknown"},
		{"bootstrap escrowed", parseBootstrapToken, "profiles: Bootstrap Token escrowed to server: YES\n", "Enabled"},
		{"bootstrap not escrowed", parseBootstrapToken, "profiles: Bootstrap Token escrowed to server: NO\n", "Disabled"},
		{"bootstrap error", parseBootstrapToken, "profiles: this command requires root\n", "Unknown"},
		{"secure token on", parseSecureTokenStatus, "Secure token is ENABLED for user alice\n", "Enabled"},
		{"secure token off", parseSecureTokenStatus, "Secure token is DISABLED for user alice\n", "Disabled"},
		{"secure token error", parseSecureTokenStatus, "User not found\n", "Unknown"},
		{"SIP on", parseCsrutilStatus, "System Integrity Protection status: enabled.\n", "enabled"},
		{"SIP off", parseCsrutilStatus, "System Integrity Protection status: disabled.\n", "disabled"},
		{"SIP custom", parseCsrutilStatus, "System Integrity Protection status: unknown\n", "unknown"},
		{"full security", parseMacSecureBoot, "Boot Policy: Full Security", "enabled"},
		{"no security", parseMacSecureBoot, "Boot Policy: No Security", "disabled"},
		{"T2 without policy", parseMacSecureBoot, "Apple T2 Security Chip", "enabled"},
		{"no iBridge", parseMacSecureBoot, "", "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.parse(c.out); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestAutoMasterBlocksUSB(t *testing.T) {
	if !autoMasterBlocksUSB("+auto_master\n" + autoMasterUSBMarker + "\n") {
		t.Error("the marker line isn't recognised")
	}
	if autoMasterBlocksUSB("# not " + autoMasterUSBMarker + "\n") {
		t.Error("the marker inside another line counts")
	}
}

func TestParseAllowUSBRestrictedJSON(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"allowed true → enabled", `{"allowUSBRestricted":true}`, "enabled"},
		{"allowed false → disabled", `{"allowUSBRestricted":false}`, "disabled"},
		{"key absent → empty", `{"otherKey":true}`, ""},
		{"empty object → empty", `{}`, ""},
		{"invalid json → empty", `not json`, ""},
		{"wrong value type → empty", `{"allowUSBRestricted":"yes"}`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseAllowUSBRestrictedJSON(c.input)
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
