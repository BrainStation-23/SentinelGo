package security

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// Command keys ("name arg1 arg2 ...") for every probe in security_darwin.go.
const (
	darwinCmdSocketFW  = "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
	darwinCmdCsrutil   = "csrutil status"
	darwinCmdIBridge   = "system_profiler SPiBridgeDataType"
	darwinCmdHardware  = "system_profiler SPHardwareDataType"
	darwinCmdSpctl     = "spctl --status"
	darwinCmdPlutil    = "plutil -convert json -o - /Library/Managed Preferences/com.apple.applicationaccess.plist"
	darwinCmdKextstat  = "kextstat"
	darwinCmdPs        = "ps -axco comm"
	darwinCmdFdeStatus = "fdesetup status"
	darwinCmdFdeKey    = "fdesetup haspersonalrecoverykey"
	darwinCmdBioutil   = "bioutil -read -system"
	darwinCmdProfiles  = "profiles status -type bootstraptoken"
	darwinCmdSecToken  = "sysadminctl -secureTokenStatus "
	darwinCmdSWUpdate  = "softwareupdate -l"
	darwinCmdConsole   = "stat -f %Su /dev/console"
	darwinCmdHistory   = "plutil -convert xml1 -o - /Library/Receipts/InstallHistory.plist"

	darwinXProtectPath    = "/Library/Apple/System/Library/CoreServices/XProtect.bundle"
	darwinXProtectVarPath = "/var/protected/xprotect/XProtect.bundle"
	darwinRemediatorPath  = "/Library/Apple/System/Library/CoreServices/XProtect.app"
	darwinMRTPath1        = "/System/Library/CoreServices/MRT.app"
	darwinMRTLog          = "/var/log/MRT.log"
)

// stubDarwinSecurityCommands replaces darwinRunCommand and
// darwinRunCommandOutput for the duration of the test. Keys in responses
// return their output (from either runner); every other command fails. The
// returned pointer records every command that was run. Use
// stubDarwinProcesses when stdout and stderr must be told apart.
func stubDarwinSecurityCommands(t *testing.T, responses map[string]string) *[]string {
	t.Helper()
	orig, origOut, origLookup := darwinRunCommand, darwinRunCommandOutput, darwinLookupBinary
	darwinLookupBinary = fakeLookupBinary
	// collectSecurity runs its checks at the same time (#682), so the
	// runners are called from several goroutines.
	var (
		mu    sync.Mutex
		calls []string
	)
	record := func(key string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, key)
	}
	darwinRunCommand = func(name string, args ...string) (string, error) {
		key := strings.Join(append([]string{name}, args...), " ")
		record(key)
		if out, ok := responses[key]; ok {
			return out, nil
		}
		return "", errors.New("command failed: " + key)
	}
	darwinRunCommandOutput = func(name string, args ...string) (string, int, error) {
		key := strings.Join(append([]string{name}, args...), " ")
		record(key)
		if out, ok := responses[key]; ok {
			return out, 0, nil
		}
		return "", -1, errors.New("command failed: " + key)
	}
	t.Cleanup(func() {
		darwinRunCommand, darwinRunCommandOutput, darwinLookupBinary = orig, origOut, origLookup
	})
	return &calls
}

// stubDarwinSecurityFS replaces darwinStat and darwinReadFile for the
// duration of the test: only paths in existing stat successfully, and only
// paths in files can be read.
func stubDarwinSecurityFS(t *testing.T, existing []string, files map[string]string) {
	t.Helper()
	origStat, origRead := darwinStat, darwinReadFile
	exists := make(map[string]bool, len(existing))
	for _, p := range existing {
		exists[p] = true
	}
	darwinStat = func(name string) (os.FileInfo, error) {
		if exists[name] {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	darwinReadFile = func(name string) ([]byte, error) {
		if c, ok := files[name]; ok {
			return []byte(c), nil
		}
		return nil, os.ErrNotExist
	}
	t.Cleanup(func() { darwinStat, darwinReadFile = origStat, origRead })
}

func ranCommand(calls []string, key string) bool {
	for _, c := range calls {
		if c == key {
			return true
		}
	}
	return false
}

func TestKnownAVApps(t *testing.T) {
	for _, app := range knownAVApps {
		if app.path == "" {
			t.Errorf("empty path for AV app %q", app.name)
		}
		if app.name == "" {
			t.Errorf("empty name for AV path %q", app.path)
		}
	}
}

func TestCollectSecureBoot(t *testing.T) {
	cases := []struct {
		name   string
		output *string
		want   string
	}{
		{"full security", strRef("Boot Policy: Full Security"), "enabled"},
		{"reduced security", strRef("Boot Policy: Reduced Security"), "enabled"},
		{"no security", strRef("Boot Policy: No Security"), "disabled"},
		{"T2 without policy line", strRef("Apple T2 Security Chip\n  Bridge OS Version: 17.4"), "enabled"},
		{"Intel Mac without T2", strRef("Intel Mac without T2"), "unknown"},
		{"empty output", strRef(""), "unknown"},
		{"command fails", nil, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			responses := map[string]string{}
			if c.output != nil {
				responses[darwinCmdIBridge] = *c.output
			}
			stubDarwinSecurityCommands(t, responses)
			if got := collectSecureBoot(); got != c.want {
				t.Errorf("collectSecureBoot() = %q, want %q", got, c.want)
			}
		})
	}
}

func TestCollectSIP(t *testing.T) {
	cases := []struct {
		name   string
		output *string
		want   string
	}{
		{"enabled", strRef("System Integrity Protection status: enabled.\n"), "enabled"},
		{"disabled", strRef("System Integrity Protection status: disabled.\n"), "disabled"},
		{"neither", strRef("System Integrity Protection status: unknown (Custom Configuration).\n"), "unknown"},
		{"empty", strRef(""), "unknown"},
		{"command fails", nil, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			responses := map[string]string{}
			if c.output != nil {
				responses[darwinCmdCsrutil] = *c.output
			}
			stubDarwinSecurityCommands(t, responses)
			if got := collectSIP(); got != c.want {
				t.Errorf("collectSIP() = %q, want %q", got, c.want)
			}
			if got := collectCoreIsolation().SIPEnabled; got != c.want {
				t.Errorf("collectCoreIsolation().SIPEnabled = %q, want %q", got, c.want)
			}
		})
	}
}

func TestAnyFirewallEnabled(t *testing.T) {
	cases := []struct {
		name     string
		profiles []shared.FirewallProfile
		want     bool
	}{
		{"nil", nil, false},
		{"all disabled", []shared.FirewallProfile{{Name: "a"}, {Name: "b"}}, false},
		{"one enabled", []shared.FirewallProfile{{Name: "a"}, {Name: "b", Enabled: true}}, true},
	}
	for _, c := range cases {
		if got := anyFirewallEnabled(c.profiles); got != c.want {
			t.Errorf("%s: anyFirewallEnabled() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCollectFirewallProfiles(t *testing.T) {
	cases := []struct {
		name   string
		output *string
		want   []shared.FirewallProfile
	}{
		{"enabled", strRef("Firewall is enabled. (State = 1)\n"),
			[]shared.FirewallProfile{{Name: "Application Firewall", Enabled: true}}},
		{"block all", strRef("Firewall is blocking all non-essential incoming connections. (State = 2)\n"),
			[]shared.FirewallProfile{{Name: "Application Firewall", Enabled: true}}},
		{"disabled", strRef("Firewall is disabled. (State = 0)\n"),
			[]shared.FirewallProfile{{Name: "Application Firewall", Enabled: false}}},
		{"unrecognised output", strRef("Operation not permitted\n"), nil},
		{"command fails", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			responses := map[string]string{}
			if c.output != nil {
				responses[darwinCmdSocketFW] = *c.output
			}
			stubDarwinSecurityCommands(t, responses)
			if got := collectFirewallProfiles(); !reflect.DeepEqual(got, c.want) {
				t.Errorf("collectFirewallProfiles() = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestBuildAVProtection(t *testing.T) {
	if got := buildAVProtection(nil); got.Products != nil {
		t.Errorf("buildAVProtection(nil).Products = %+v, want nil", got.Products)
	}

	got := buildAVProtection([]shared.AntivirusProduct{
		{Name: "Malwarebytes", Enabled: "unknown"},
		{Name: "Gatekeeper", Enabled: "enabled"},
		{Name: "Other", Enabled: "DISABLED"},
	})
	base := func(name, rtp, svc string) shared.AntivirusDetails {
		return shared.AntivirusDetails{
			ProductName: name, Vendor: "Unknown", Version: "Unknown",
			RealTimeProtectionState: rtp, ServiceStatus: svc, UpdateStatus: "Unknown",
		}
	}
	want := []shared.AntivirusDetails{
		base("Malwarebytes", "Unknown", "Unknown"),
		base("Gatekeeper", "Enabled", "Running"),
		base("Other", "Disabled", "Stopped"),
	}
	if !reflect.DeepEqual(got.Products, want) {
		t.Errorf("Products =\n  %+v\nwant\n  %+v", got.Products, want)
	}
}

func bundlePlistCmd(bundle string) string {
	return "plutil -convert xml1 -o - " + bundle + "/Contents/Info.plist"
}

func versionPlist(version string) string {
	return `<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>` + version + `</string></dict></plist>`
}

func TestCollectAppleMalwareTools(t *testing.T) {
	t.Run("versions and install dates", func(t *testing.T) {
		stubDarwinSecurityFS(t, []string{darwinXProtectPath, darwinXProtectVarPath, darwinRemediatorPath, darwinMRTPath1}, nil)
		stubDarwinSecurityCommands(t, map[string]string{
			// The newest XProtect copy is the one in use.
			bundlePlistCmd(darwinXProtectPath):    versionPlist("5377"),
			bundlePlistCmd(darwinXProtectVarPath): versionPlist("5380"),
			bundlePlistCmd(darwinRemediatorPath):  versionPlist("171"),
			darwinCmdHistory:                      installHistoryFixture,
			// MRT's plist can't be read.
		})
		got := collectAppleMalwareTools()
		tool := func(name, version, updated string) shared.AntivirusDetails {
			return shared.AntivirusDetails{
				ProductName: name, Vendor: "Apple", Version: version, LastUpdateTime: updated,
				RealTimeProtectionState: "Unknown", ServiceStatus: "Unknown", UpdateStatus: "Unknown",
			}
		}
		want := appleMalwareTools{
			xprotectVersion: "5380",
			mrtInstalled:    true,
			details: []shared.AntivirusDetails{
				tool("XProtect", "5380", "2026-12-18T11:11:42Z"),
				tool("XProtect Remediator", "171", "2026-11-21T12:46:03Z"),
				tool("Malware Removal Tool", "Unknown", ""),
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
	})
	t.Run("nothing installed", func(t *testing.T) {
		stubDarwinSecurityFS(t, nil, nil)
		stubDarwinSecurityCommands(t, nil)
		if got := collectAppleMalwareTools(); !reflect.DeepEqual(got, appleMalwareTools{}) {
			t.Errorf("got %+v, want nothing", got)
		}
	})
}

func TestCollectEDRInfo(t *testing.T) {
	t.Run("nothing installed and ps fails", func(t *testing.T) {
		stubDarwinSecurityCommands(t, nil)
		stubDarwinSecurityFS(t, nil, nil)
		if got := collectEDRInfo(); got.Agents != nil {
			t.Errorf("Agents = %+v, want nil", got.Agents)
		}
	})

	t.Run("installed, but ps fails", func(t *testing.T) {
		stubDarwinSecurityCommands(t, nil)
		stubDarwinSecurityFS(t, []string{"/opt/osquery"}, nil)
		got := collectEDRInfo().Agents
		if len(got) != 1 || got[0].ServiceStatus != "Unknown" || got[0].HealthStatus != "Unknown" ||
			got[0].Running || got[0].Stopped || got[0].Healthy || got[0].Unhealthy || got[0].Offline {
			t.Errorf("agents = %+v, want Osquery in an unknown state", got)
		}
	})

	t.Run("detected by process and by path", func(t *testing.T) {
		stubDarwinSecurityCommands(t, map[string]string{
			darwinCmdPs: "COMM\nlaunchd\n  falcon-sensor  \nsentineld\n",
		})
		stubDarwinSecurityFS(t, []string{"/usr/local/bin/velociraptor", "/var/db/osquery"}, nil)

		got := collectEDRInfo().Agents

		type summary struct {
			Name, Vendor, Service, Health                string
			Installed, Running, Stopped, Healthy, Unheal bool
			Offline                                      bool
		}
		var gotSum []summary
		for _, a := range got {
			if a.AgentVersion != "Unknown" || a.ConnectivityStatus != "Unknown" || a.TamperProtectionStatus != "Unknown" {
				t.Errorf("agent %q has unexpected placeholder fields: %+v", a.AgentName, a)
			}
			gotSum = append(gotSum, summary{
				a.AgentName, a.Vendor, a.ServiceStatus, a.HealthStatus,
				a.Installed, a.Running, a.Stopped, a.Healthy, a.Unhealthy, a.Offline,
			})
		}
		want := []summary{
			{"CrowdStrike Falcon", "CrowdStrike", "Running", "Healthy", true, true, false, true, false, false},
			{"SentinelOne Singularity", "SentinelOne", "Running", "Healthy", true, true, false, true, false, false},
			{"Velociraptor", "Velociraptor", "Stopped", "Unhealthy", true, false, true, false, true, true},
			{"Osquery", "Osquery", "Stopped", "Unhealthy", true, false, true, false, true, true},
		}
		if !reflect.DeepEqual(gotSum, want) {
			t.Errorf("agents =\n  %+v\nwant\n  %+v", gotSum, want)
		}
	})
}

func TestCollectDeviceEncryption(t *testing.T) {
	cases := []struct {
		name      string
		responses map[string]string
		want      shared.DeviceEncryptionInfo
		wantKeyQ  bool
	}{
		{
			name:      "fdesetup fails",
			responses: map[string]string{darwinCmdFdeKey: "true\n"},
			want: shared.DeviceEncryptionInfo{
				EncryptionProvider: "Unknown", EncryptionStatus: "Unknown",
				ProtectionStatus: "Unknown", RecoveryKeyBackupStatus: "Unknown",
			},
			wantKeyQ: false,
		},
		{
			name:      "FileVault on with personal recovery key",
			responses: map[string]string{darwinCmdFdeStatus: "FileVault is On.\n", darwinCmdFdeKey: "true\n"},
			want: shared.DeviceEncryptionInfo{
				EncryptionProvider: "FileVault", EncryptionStatus: "Encrypted",
				ProtectionStatus: "Enabled", RecoveryKeyBackupStatus: "Backed Up",
			},
			wantKeyQ: true,
		},
		{
			name:      "FileVault on, recovery key query fails",
			responses: map[string]string{darwinCmdFdeStatus: "FileVault is On.\n"},
			want: shared.DeviceEncryptionInfo{
				EncryptionProvider: "FileVault", EncryptionStatus: "Encrypted",
				ProtectionStatus: "Enabled", RecoveryKeyBackupStatus: "Unknown",
			},
			wantKeyQ: true,
		},
		{
			name:      "FileVault off, no recovery key",
			responses: map[string]string{darwinCmdFdeStatus: "FileVault is Off.\n", darwinCmdFdeKey: "false\n"},
			want: shared.DeviceEncryptionInfo{
				EncryptionProvider: "None", EncryptionStatus: "Unencrypted",
				ProtectionStatus: "Disabled", RecoveryKeyBackupStatus: "Unknown",
			},
			wantKeyQ: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := stubDarwinSecurityCommands(t, c.responses)
			if got := collectDeviceEncryption(); !reflect.DeepEqual(got, c.want) {
				t.Errorf("collectDeviceEncryption() = %+v, want %+v", got, c.want)
			}
			if ran := ranCommand(*calls, darwinCmdFdeKey); ran != c.wantKeyQ {
				t.Errorf("recovery key queried = %v, want %v", ran, c.wantKeyQ)
			}
		})
	}
}

func TestCollectHardwareSecurity(t *testing.T) {
	cases := []struct {
		name                          string
		responses                     map[string]string
		wantEnclave, wantLock, wantSB string
	}{
		{
			name: "Apple Silicon",
			responses: map[string]string{
				darwinCmdHardware: "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Pro\n      Chip: Apple M2 Pro\n      Activation Lock Status: Disabled\n",
				darwinCmdIBridge:  "Boot Policy: Full Security\n",
			},
			wantEnclave: "Enabled", wantLock: "Disabled", wantSB: "enabled",
		},
		{
			name: "Intel with T2",
			responses: map[string]string{
				// SPHardwareDataType does not name the T2; SPiBridgeDataType does.
				darwinCmdHardware: "Model Name: MacBook Pro\n  Processor Name: Quad-Core Intel Core i7\n",
				darwinCmdIBridge:  "Controller Information:\n  Model Name: Apple T2 Security Chip\n  Boot Policy: No Security\n",
			},
			wantEnclave: "Enabled", wantLock: "Unknown", wantSB: "disabled",
		},
		{
			name: "Intel without T2",
			responses: map[string]string{
				darwinCmdHardware: "Hardware Overview:\n  Model Name: iMac\n  Processor Name: 6-Core Intel Core i5\n  Activation Lock Status: Enabled\n",
				darwinCmdIBridge:  "",
			},
			wantEnclave: "Unsupported", wantLock: "Enabled", wantSB: "unknown",
		},
		{
			name:        "system_profiler fails",
			responses:   map[string]string{},
			wantEnclave: "Unknown", wantLock: "Unknown", wantSB: "unknown",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stubDarwinSecurityCommands(t, c.responses)
			got := collectHardwareSecurity()
			if got.TPMStatus != "Unsupported" || got.TPMVersion != "None" {
				t.Errorf("TPM = %q/%q, want Unsupported/None", got.TPMStatus, got.TPMVersion)
			}
			if got.SecureEnclaveStatus != c.wantEnclave {
				t.Errorf("SecureEnclaveStatus = %q, want %q", got.SecureEnclaveStatus, c.wantEnclave)
			}
			if got.ActivationLockStatus != c.wantLock {
				t.Errorf("ActivationLockStatus = %q, want %q", got.ActivationLockStatus, c.wantLock)
			}
			if got.SecureBootStatus != c.wantSB {
				t.Errorf("SecureBootStatus = %q, want %q", got.SecureBootStatus, c.wantSB)
			}
		})
	}
}

// signInAt makes user the one signed in at the console.
func signInAt(responses map[string]string, user string) {
	if user != "" {
		responses[darwinCmdConsole] = user + "\n"
		responses["id -u "+user] = "501\n"
	}
}

func TestCollectIdentityAccessControl(t *testing.T) {
	type want struct {
		touchID, bootstrap, secureToken, patch, rsr string
	}
	cases := []struct {
		name         string
		console      string // "" when nobody is signed in
		responses    map[string]string
		want         want
		wantTokenCmd string // "" means sysadminctl must not run
	}{
		{
			name:    "everything enabled, rapid security response pending",
			console: "alice",
			responses: map[string]string{
				darwinCmdBioutil:            "System Touch ID configuration:\n\tTouch ID functionality: 1\n\tTouch ID for unlock: 1\n",
				darwinCmdProfiles:           "profiles: Bootstrap Token supported on server: YES\nprofiles: Bootstrap Token escrowed to server: YES\n",
				darwinCmdSecToken + "alice": "Secure token is ENABLED for user alice\n",
				darwinCmdSWUpdate:           "* Label: macOS Ventura 13.3.1 (a)\n\tTitle: Rapid Security Response macOS 13.3.1 (a), Recommended: YES, Action: restart,\n",
			},
			want:         want{"Enabled", "Enabled", "Enabled", "Non-Compliant", "Out of Date"},
			wantTokenCmd: darwinCmdSecToken + "alice",
		},
		{
			name:    "secure token disabled, all else fails",
			console: "svc",
			responses: map[string]string{
				darwinCmdSecToken + "svc": "Secure token is DISABLED for user svc\n",
			},
			want:         want{"Unknown", "Unknown", "Disabled", "Unknown", "Unknown"},
			wantTokenCmd: darwinCmdSecToken + "svc",
		},
		{
			name: "nobody signed in: secure token not queried; ordinary security update",
			responses: map[string]string{
				darwinCmdBioutil:  "System Touch ID configuration:\n\tTouch ID functionality: 1\n\tTouch ID for unlock: 0\n",
				darwinCmdProfiles: "profiles: Bootstrap Token supported on server: YES\nprofiles: Bootstrap Token escrowed to server: YES\n",
				darwinCmdSWUpdate: "* Label: Security Update 2024-001\n",
			},
			want: want{"Disabled", "Enabled", "Unknown", "Non-Compliant", "Up to Date"},
		},
		{
			name:    "unrecognised secure token output; non-security update",
			console: "bob",
			responses: map[string]string{
				darwinCmdSecToken + "bob": "something unexpected\n",
				darwinCmdSWUpdate:         "* Label: Safari17.4\n\tTitle: Safari, Version: 17.4, Recommended: YES,\n",
			},
			want:         want{"Unknown", "Unknown", "Unknown", "Compliant", "Up to Date"},
			wantTokenCmd: darwinCmdSecToken + "bob",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The agent's own account must not be asked about (#717).
			t.Setenv("USER", "root")
			signInAt(c.responses, c.console)
			calls := stubDarwinSecurityCommands(t, c.responses)

			id := collectIdentityAccessControl()
			got := want{id.TouchIDStatus, id.BootstrapTokenStatus, id.SecureTokenStatus,
				id.PatchComplianceStatus, id.RapidSecurityResponses}
			if got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}

			var tokenCmds []string
			for _, cmd := range *calls {
				if strings.HasPrefix(cmd, darwinCmdSecToken) {
					tokenCmds = append(tokenCmds, cmd)
				}
			}
			switch {
			case c.wantTokenCmd == "" && len(tokenCmds) != 0:
				t.Errorf("sysadminctl ran %q, want not run", tokenCmds)
			case c.wantTokenCmd != "" && !reflect.DeepEqual(tokenCmds, []string{c.wantTokenCmd}):
				t.Errorf("sysadminctl ran %q, want [%q]", tokenCmds, c.wantTokenCmd)
			}
		})
	}
}

func TestCollectAV(t *testing.T) {
	stubDarwinSecurityCommands(t, map[string]string{darwinCmdSpctl: "assessments enabled\n"})
	stubDarwinSecurityFS(t, []string{
		"/Applications/Falcon.app",
		"/Library/CS/falconctl",
		"/Library/Sophos Anti-Virus Extension",
	}, nil)
	process := func(name string) shared.AntivirusProduct {
		return shared.AntivirusProduct{Name: name, Enabled: "unknown", UpToDate: "unknown", Source: "process"}
	}
	// A product at two paths is listed once; Gatekeeper isn't an antivirus (#717).
	want := []shared.AntivirusProduct{process(avCrowdStrikeFalcon), process("Sophos AV")}
	if got := collectAV(); !reflect.DeepEqual(got, want) {
		t.Errorf("collectAV() = %+v, want %+v", got, want)
	}
}

func TestCollectUSBMassStorage(t *testing.T) {
	cases := []struct {
		name         string
		responses    map[string]string
		autoMaster   string // /etc/auto_master content; "" = unreadable
		want         string
		wantKextstat bool
	}{
		{
			name:         "MDM policy restricts USB",
			responses:    map[string]string{darwinCmdPlutil: `{"allowUSBRestricted":false}`, darwinCmdKextstat: "IOUSBMassStorageClass"},
			want:         "disabled",
			wantKextstat: false,
		},
		{
			name:         "MDM policy allows USB",
			responses:    map[string]string{darwinCmdPlutil: `{"allowUSBRestricted":true}`},
			want:         "enabled",
			wantKextstat: false,
		},
		{
			name:         "no MDM plist, mass storage kext loaded",
			responses:    map[string]string{darwinCmdKextstat: "  42  0 0xffffff7f8 com.apple.iokit.IOUSBMassStorageClass (4.0.4)\n"},
			want:         "enabled",
			wantKextstat: true,
		},
		{
			name:         "MDM plist without key, kext not loaded",
			responses:    map[string]string{darwinCmdPlutil: `{}`, darwinCmdKextstat: "com.apple.kpi.bsd\n"},
			want:         "unknown",
			wantKextstat: true,
		},
		{
			name:         "usb-storage-disable marker, kext still loaded",
			responses:    map[string]string{darwinCmdKextstat: "com.apple.iokit.IOUSBMassStorageClass\n"},
			autoMaster:   "+auto_master\t\t# Use directory service\n/net\t\t\t-hosts\t\t-nobrowse,hidefromfinder,nosuid\n# SentinelOps: USB mass storage disabled\n",
			want:         "disabled",
			wantKextstat: false,
		},
		{
			name:         "auto_master without the marker",
			responses:    map[string]string{darwinCmdKextstat: "com.apple.iokit.IOUSBMassStorageClass\n"},
			autoMaster:   "+auto_master\t\t# Use directory service\n/home\t\t\tauto_home\t-nobrowse,hidefromfinder\n",
			want:         "enabled",
			wantKextstat: true,
		},
		{
			name:         "MDM policy wins over the marker",
			responses:    map[string]string{darwinCmdPlutil: `{"allowUSBRestricted":true}`},
			autoMaster:   "# SentinelOps: USB mass storage disabled\n",
			want:         "enabled",
			wantKextstat: false,
		},
		{
			name:         "everything fails",
			responses:    map[string]string{},
			want:         "unknown",
			wantKextstat: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := stubDarwinSecurityCommands(t, c.responses)
			files := map[string]string{}
			if c.autoMaster != "" {
				files[autoMasterPath] = c.autoMaster
			}
			stubDarwinSecurityFS(t, nil, files)
			if got := collectUSBMassStorage(); got != c.want {
				t.Errorf("collectUSBMassStorage() = %q, want %q", got, c.want)
			}
			if ran := ranCommand(*calls, darwinCmdKextstat); ran != c.wantKextstat {
				t.Errorf("kextstat ran = %v, want %v", ran, c.wantKextstat)
			}
		})
	}
}

// TestCollect_DarwinStubbed drives the whole macOS collector with canned
// command output and a fake filesystem. Listening ports still come from the
// real host via gopsutil, so nothing derived from them is asserted.
func TestCollect_DarwinStubbed(t *testing.T) {
	stubDarwinSecurityCommands(t, map[string]string{
		darwinCmdSocketFW:  "Firewall is enabled. (State = 1)\n",
		darwinCmdCsrutil:   "System Integrity Protection status: enabled.\n",
		darwinCmdIBridge:   "Boot Policy: Full Security\n",
		darwinCmdHardware:  "Chip: Apple M1\nActivation Lock Status: Disabled\n",
		darwinCmdSpctl:     "assessments enabled\n",
		darwinCmdPlutil:    `{"allowUSBRestricted":false}`,
		darwinCmdPs:        "launchd\n",
		darwinCmdFdeStatus: "FileVault is On.\n",
		darwinCmdFdeKey:    "true\n",
		darwinCmdSWUpdate:  "Software Update Tool\n\nFinding available software\nNo new software available.\n",
		darwinCmdHistory:   installHistoryFixture,

		bundlePlistCmd(darwinXProtectPath): versionPlist("5380"),
	})
	stubDarwinSecurityFS(t,
		[]string{darwinMRTPath1, darwinXProtectPath},
		map[string]string{darwinMRTLog: "2024-05-06 07:08:09 MRT scan complete\n"})

	info := Collect()

	if fwOn(info.FirewallEnabled) != "true" {
		t.Errorf("FirewallEnabled = %v, want true", fwOn(info.FirewallEnabled))
	}
	if want := []shared.FirewallProfile{{Name: "Application Firewall", Enabled: true}}; !reflect.DeepEqual(info.FirewallProfiles, want) {
		t.Errorf("FirewallProfiles = %+v, want %+v", info.FirewallProfiles, want)
	}
	wantAV := []shared.AntivirusProduct{{Name: "XProtect", Enabled: "unknown", UpToDate: "unknown", Source: "bundle"}}
	if !reflect.DeepEqual(info.AntivirusProducts, wantAV) {
		t.Errorf("AntivirusProducts = %+v, want %+v", info.AntivirusProducts, wantAV)
	}
	if info.CoreIsolation.SIPEnabled != "enabled" {
		t.Errorf("CoreIsolation.SIPEnabled = %q, want enabled", info.CoreIsolation.SIPEnabled)
	}
	if info.SecureBootEnabled != "enabled" {
		t.Errorf("SecureBootEnabled = %q, want enabled", info.SecureBootEnabled)
	}
	if info.USBMassStorageEnabled != "disabled" {
		t.Errorf("USBMassStorageEnabled = %q, want disabled", info.USBMassStorageEnabled)
	}
	wantKH := shared.KernelHardeningInfo{SIPEnabled: "enabled", USBMassStorageEnabled: "disabled"}
	if !reflect.DeepEqual(info.KernelHardening, wantKH) {
		t.Errorf("KernelHardening = %+v, want %+v", info.KernelHardening, wantKH)
	}

	av := info.AntivirusProtection
	if av.XProtectVersion != "5380" {
		t.Errorf("XProtectVersion = %q, want 5380", av.XProtectVersion)
	}
	if !av.MRTInstalled {
		t.Error("MRTInstalled = false, want true")
	}
	if len(av.Products) != 2 {
		t.Fatalf("AntivirusProtection.Products = %+v, want XProtect + MRT", av.Products)
	}
	if xp := av.Products[0]; xp.ProductName != "XProtect" || xp.Version != "5380" ||
		xp.LastUpdateTime != "2026-12-18T11:11:42Z" || xp.RealTimeProtectionState != "Unknown" {
		t.Errorf("Products[0] = %+v, want XProtect with its version and date", xp)
	}
	if mrt := av.Products[1]; mrt.ProductName != "Malware Removal Tool" || mrt.ServiceStatus != "Unknown" ||
		mrt.ScanInfo == nil || mrt.ScanInfo.LastScanTime != "2024-05-06 07:08:09" || mrt.ScanInfo.ScanResult != "Unknown" {
		t.Errorf("Products[1] = %+v, want MRT with the log's time and nothing claimed", mrt)
	}
	if ac := info.ApplicationControl; ac == nil || ac.Product != shared.AppControlGatekeeper {
		t.Errorf("ApplicationControl = %+v, want Gatekeeper", ac)
	}
	if ps := info.PostureSummary; ps.AntivirusHealth != "Unknown" {
		t.Errorf("AntivirusHealth = %q, want Unknown", ps.AntivirusHealth)
	}

	if len(info.EDRXDRDetection.Agents) != 0 {
		t.Errorf("EDR agents = %+v, want none", info.EDRXDRDetection.Agents)
	}
	if info.DeviceEncryption.EncryptionProvider != "FileVault" || info.DeviceEncryption.RecoveryKeyBackupStatus != "Backed Up" {
		t.Errorf("DeviceEncryption = %+v", info.DeviceEncryption)
	}
	hw := info.HardwareSecurity
	if hw.SecureEnclaveStatus != "Enabled" || hw.ActivationLockStatus != "Disabled" || hw.SecureBootStatus != "enabled" {
		t.Errorf("HardwareSecurity = %+v", hw)
	}
	id := info.IdentityAccessControl
	if id.SecureTokenStatus != "Unknown" || id.PatchComplianceStatus != "Compliant" || id.TouchIDStatus != "Unknown" {
		t.Errorf("IdentityAccessControl = %+v", id)
	}
}

func strRef(s string) *string { return &s }

// collectSecurity runs its checks at the same time and times each of them
// (#682): the Software Update list, FileVault and SIP each wait until all
// three have started, which never happens one after another.
func TestCollectSecurity_RunsChecksTogether(t *testing.T) {
	t.Setenv("USER", "")
	t.Setenv("LOGNAME", "")
	stubDarwinSecurityCommands(t, map[string]string{
		"softwareupdate -l": "Software Update found the following new or updated software:\n* Label: Security Update 2026-004\n",
		darwinCmdFdeStatus:  "FileVault is On.\n",
		darwinCmdCsrutil:    "System Integrity Protection status: enabled.\n",
	})
	stubDarwinSecurityFS(t, nil, nil)
	meet := rendezvous(t, "softwareupdate -l", darwinCmdFdeStatus, darwinCmdCsrutil)
	run := darwinRunCommand
	darwinRunCommand = func(name string, args ...string) (string, error) {
		meet(strings.Join(append([]string{name}, args...), " "))
		return run(name, args...)
	}
	runOutput := darwinRunCommandOutput
	darwinRunCommandOutput = func(name string, args ...string) (string, int, error) {
		meet(strings.Join(append([]string{name}, args...), " "))
		return runOutput(name, args...)
	}

	info := collectSecurity()

	assertCheckTimings(t, []string{
		"software_update", "device_encryption", "hardware_security", "identity_access", "firewall",
		"antivirus", "xprotect", "core_isolation", "secure_boot", "listening_ports",
		"usb_storage", "edr",
		"screen_lock", "password_policy", "login_window", "remote_access", "patching",
		"audit_logging", "time_sync", "backup", "app_control",
	})
	if id := info.IdentityAccessControl; id.PatchComplianceStatus != "Non-Compliant" || id.TouchIDStatus != "Unknown" {
		t.Errorf("identity = %+v, want the security update from its own check", id)
	}
	if info.DeviceEncryption.EncryptionProvider != "FileVault" || info.CoreIsolation.SIPEnabled != "enabled" {
		t.Errorf("encryption = %+v, SIP = %q", info.DeviceEncryption, info.CoreIsolation.SIPEnabled)
	}
}

// With every command and file unreadable, nothing may be sent as a definite
// answer (#714, #734).
func TestCollectSecurity_EverythingFails(t *testing.T) {
	stubDarwinSecurityCommands(t, nil)
	stubDarwinSecurityFS(t, nil, nil)
	info := collectSecurity()
	for field, got := range map[string]string{
		"encryption_status":      info.DeviceEncryption.EncryptionStatus,
		"encryption_provider":    info.DeviceEncryption.EncryptionProvider,
		"protection_status":      info.DeviceEncryption.ProtectionStatus,
		"recovery_key_backup":    info.DeviceEncryption.RecoveryKeyBackupStatus,
		"secure_enclave_status":  info.HardwareSecurity.SecureEnclaveStatus,
		"activation_lock_status": info.HardwareSecurity.ActivationLockStatus,
		"secure_boot_status":     info.HardwareSecurity.SecureBootStatus,
		"secure_boot_enabled":    info.SecureBootEnabled,
		"sip_enabled":            info.CoreIsolation.SIPEnabled,
		"touch_id_status":        info.IdentityAccessControl.TouchIDStatus,
		"bootstrap_token_status": info.IdentityAccessControl.BootstrapTokenStatus,
		"secure_token_status":    info.IdentityAccessControl.SecureTokenStatus,
		"patch_compliance":       info.IdentityAccessControl.PatchComplianceStatus,
		"rapid_security":         info.IdentityAccessControl.RapidSecurityResponses,
		"firewall_state":         info.FirewallSecurity.FirewallState,
		"usb_mass_storage":       info.USBMassStorageEnabled,
	} {
		if !strings.EqualFold(got, "Unknown") {
			t.Errorf("%s = %q, want Unknown", field, got)
		}
	}
	if info.FirewallEnabled != nil || info.ScreenLock != nil || info.TimeSync != nil || info.ApplicationControl != nil {
		t.Errorf("unread values sent: %+v", info)
	}
	if len(info.AntivirusProducts) != 0 || len(info.AntivirusProtection.Products) != 0 || len(info.EDRXDRDetection.Agents) != 0 {
		t.Errorf("products sent: %+v %+v", info.AntivirusProtection, info.EDRXDRDetection)
	}
}
