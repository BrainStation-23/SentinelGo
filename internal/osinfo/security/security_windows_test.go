package security

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func TestParseNetshFirewall(t *testing.T) {
	input := `
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
`
	profiles := parseNetshFirewall(input)
	if len(profiles) != 3 {
		t.Fatalf("expected 3 profiles, got %d", len(profiles))
	}
	cases := []struct {
		name    string
		enabled bool
	}{
		{"Domain", true},
		{"Private", true},
		{"Public", false},
	}
	for i, c := range cases {
		if profiles[i].Name != c.name {
			t.Errorf("profile[%d]: got name %q, want %q", i, profiles[i].Name, c.name)
		}
		if profiles[i].Enabled != c.enabled {
			t.Errorf("profile[%d] %q: got enabled=%v, want %v", i, c.name, profiles[i].Enabled, c.enabled)
		}
	}
}

func TestParseNetshFirewallAllOff(t *testing.T) {
	input := `
Domain Profile Settings:
State                                 OFF

Private Profile Settings:
State                                 OFF

Public Profile Settings:
State                                 OFF
`
	profiles := parseNetshFirewall(input)
	for _, p := range profiles {
		if p.Enabled {
			t.Errorf("profile %q should be disabled", p.Name)
		}
	}
}

func TestParseRegDWORD(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		valueName string
		want      int
	}{
		{
			name: "hex value 1",
			input: `
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecureBoot\State
    UEFISecureBootEnabled    REG_DWORD    0x1
`,
			valueName: "UEFISecureBootEnabled",
			want:      1,
		},
		{
			name: "hex value 0",
			input: `
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\DeviceGuard
    EnableVirtualizationBasedSecurity    REG_DWORD    0x0
`,
			valueName: "EnableVirtualizationBasedSecurity",
			want:      0,
		},
		{
			name:      "key not found",
			input:     "ERROR: The system was unable to find the specified registry key or value.",
			valueName: "Enabled",
			want:      -1,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseRegDWORD(c.input, c.valueName)
			if got != c.want {
				t.Errorf("got %d, want %d", got, c.want)
			}
		})
	}
}

func TestUsbStorStartToState(t *testing.T) {
	cases := []struct {
		v    int
		want string
	}{
		{4, "disabled"}, // SERVICE_DISABLED — Group Policy / MDM enforcement
		{3, "enabled"},  // SERVICE_DEMAND_START
		{2, "enabled"},  // SERVICE_AUTO_START
		{1, "enabled"},  // SERVICE_SYSTEM_START
		{0, "enabled"},  // SERVICE_BOOT_START
		{-1, "unknown"}, // parseRegDWORD sentinel for missing key
		{5, "unknown"},  // unexpected value
	}
	for _, c := range cases {
		got := usbStorStartToState(c.v)
		if got != c.want {
			t.Errorf("usbStorStartToState(%d) = %q, want %q", c.v, got, c.want)
		}
	}
}

// Deny_All 1/0/missing × USBSTOR Start 3/4/missing (#653).
func TestUsbStorageState(t *testing.T) {
	cases := []struct {
		denyAll, start int
		want           string
	}{
		{1, 3, "disabled"}, // MDM / GPO deny-all, driver left alone
		{1, 4, "disabled"},
		{1, -1, "disabled"},
		{0, 3, "enabled"},
		{0, 4, "disabled"},
		{0, -1, "unknown"},
		{-1, 3, "enabled"},
		{-1, 4, "disabled"},
		{-1, -1, "unknown"},
	}
	for _, c := range cases {
		if got := usbStorageState(c.denyAll, c.start); got != c.want {
			t.Errorf("usbStorageState(%d, %d) = %q, want %q", c.denyAll, c.start, got, c.want)
		}
	}
}

func TestParseAVProductsJSON(t *testing.T) {
	t.Run("array with one enabled product", func(t *testing.T) {
		// productState 397568 = 0x61100: bits 12-15 = 1 (enabled), bits 4-7 = 0 (up-to-date)
		input := `[{"displayName":"Windows Defender","productState":397568}]`
		products := parseAVProductsJSON(input)
		if len(products) != 1 {
			t.Fatalf("expected 1 product, got %d", len(products))
		}
		if products[0].Name != "Windows Defender" {
			t.Errorf("got name %q", products[0].Name)
		}
		if products[0].Enabled != "enabled" {
			t.Errorf("got enabled=%q, want enabled", products[0].Enabled)
		}
		if products[0].UpToDate != "yes" {
			t.Errorf("got up_to_date=%q, want yes", products[0].UpToDate)
		}
		if products[0].Source != "SecurityCenter2" {
			t.Errorf("got source=%q", products[0].Source)
		}
	})

	t.Run("single object (not array)", func(t *testing.T) {
		input := `{"displayName":"Malwarebytes","productState":266240}`
		products := parseAVProductsJSON(input)
		if len(products) != 1 {
			t.Fatalf("expected 1 product, got %d", len(products))
		}
		if products[0].Name != "Malwarebytes" {
			t.Errorf("got name %q", products[0].Name)
		}
	})

	t.Run("multiple products", func(t *testing.T) {
		input := `[{"displayName":"Windows Defender","productState":397568},{"displayName":"Malwarebytes","productState":266240}]`
		products := parseAVProductsJSON(input)
		if len(products) != 2 {
			t.Fatalf("expected 2 products, got %d", len(products))
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		products := parseAVProductsJSON("{not json}")
		if products != nil {
			t.Errorf("expected nil for invalid JSON, got %v", products)
		}
	})

	t.Run("empty string", func(t *testing.T) {
		products := parseAVProductsJSON("")
		if products != nil {
			t.Errorf("expected nil for empty string, got %v", products)
		}
	})
}

func TestCollectFirewallSecurity(t *testing.T) {
	cases := []struct {
		name     string
		profiles []shared.FirewallProfile
		want     string
	}{
		{
			name: "all enabled",
			profiles: []shared.FirewallProfile{
				{Name: "Domain", Enabled: true},
				{Name: "Private", Enabled: true},
			},
			want: "Enabled",
		},
		{
			name: "partially enabled",
			profiles: []shared.FirewallProfile{
				{Name: "Domain", Enabled: true},
				{Name: "Private", Enabled: false},
			},
			want: "Partially Enabled",
		},
		{
			name: "all disabled",
			profiles: []shared.FirewallProfile{
				{Name: "Domain", Enabled: false},
				{Name: "Private", Enabled: false},
			},
			want: "Disabled",
		},
		{
			name:     "empty profiles: no data is unknown, not disabled",
			profiles: []shared.FirewallProfile{},
			want:     "Unknown",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := collectFirewallSecurity(c.profiles)
			if got.FirewallState != c.want {
				t.Errorf("got %q, want %q", got.FirewallState, c.want)
			}
		})
	}
}

func TestParseRegSZ(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		valueName string
		want      string
	}{
		{
			name: "standard string value",
			input: `
HKEY_LOCAL_MACHINE\SOFTWARE\CrowdStrike\Falcon
    version    REG_SZ    6.40.12345.0
`,
			valueName: "version",
			want:      "6.40.12345.0",
		},
		{
			name:      "value not found",
			input:     "ERROR: The system was unable to find the specified registry key or value.",
			valueName: "version",
			want:      "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseRegSZ(c.input, c.valueName)
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// stubWindowsCommands makes every command fail except those in out, keyed by
// the space-joined command line (a PowerShell script is its own key).
func stubWindowsCommands(t *testing.T, out map[string]string) {
	t.Helper()
	run, runOut, ps, mde := windowsRunCommand, windowsRunCommandOutput, windowsRunPowerShell, readMDEOnboarding
	t.Cleanup(func() {
		windowsRunCommand, windowsRunCommandOutput, windowsRunPowerShell, readMDEOnboarding = run, runOut, ps, mde
	})
	lookup := func(key string) (string, error) {
		if o, ok := out[key]; ok {
			return o, nil
		}
		return "", errors.New("command failed: " + key)
	}
	windowsRunCommand = func(name string, args ...string) (string, error) {
		return lookup(strings.Join(append([]string{name}, args...), " "))
	}
	windowsRunCommandOutput = func(name string, args ...string) (string, int, error) {
		o, err := lookup(strings.Join(append([]string{name}, args...), " "))
		if err != nil {
			return "", -1, err
		}
		return o, 0, nil
	}
	windowsRunPowerShell = lookup
}

// With every command failing, nothing may be sent as a definite answer
// (#713, #714, #734).
func TestWindowsCollectors_CommandsFail(t *testing.T) {
	stubWindowsCommands(t, nil)
	readMDEOnboarding = func() (int, bool) { return 0, false }

	enc := collectDeviceEncryption()
	hw := collectHardwareSecurity()
	for field, got := range map[string]string{
		"encryption_status":   enc.EncryptionStatus,
		"encryption_provider": enc.EncryptionProvider,
		"protection_status":   enc.ProtectionStatus,
		"recovery_key_backup": enc.RecoveryKeyBackupStatus,
		"tpm_status":          hw.TPMStatus,
		"tpm_version":         hw.TPMVersion,
		"secure_boot_status":  hw.SecureBootStatus,
		"usb_mass_storage":    collectUSBMassStorage(),
	} {
		if !strings.EqualFold(got, "Unknown") {
			t.Errorf("%s = %q, want Unknown", field, got)
		}
	}
	if _, guards := collectCoreIsolation(); guards.credentialGuard != "Unknown" || guards.deviceGuard != "Unknown" {
		t.Errorf("guards = %+v, want Unknown", guards)
	}
	if d := collectWindowsDefenderDetails(); d != nil {
		t.Errorf("Defender = %+v, want none", d)
	}
	if av := collectAV(); av != nil {
		t.Errorf("AV = %+v, want none", av)
	}
	if fw := collectFirewallProfiles(); fw != nil {
		t.Errorf("firewall profiles = %+v, want none", fw)
	}
	if _, ok := collectWindowsFirewall(); ok {
		t.Error("the firewall read as successful")
	}
	if edr := collectEDRInfo(); len(edr.Agents) != 0 || edr.MDEOnboardingState != nil {
		t.Errorf("EDR = %+v, want none", edr)
	}
	if u := searchMissingUpdates(); u.ok {
		t.Errorf("missing updates = %+v, want a failed search", u)
	}
	if _, _, ok := readAuditpolBackup(); ok {
		t.Error("the audit policy read as successful")
	}
	if _, _, _, known := readServiceStatus("sshd"); known {
		t.Error("a failed sc.exe read as an answer")
	}

	// sshd's state, and whether the clock is synchronised, are left out.
	if r := collectWindowsRemoteAccess(nil); r != nil && r.SSHEnabled != nil {
		t.Errorf("ssh_enabled = %v, want it left out", *r.SSHEnabled)
	}
	if ts := collectWindowsTimeSync(); ts != nil && ts.LastSuccessAt != "" {
		t.Errorf("time sync = %+v, want no last sync time", ts)
	}
}

func TestCollectIdentityAccessControl_Updates(t *testing.T) {
	guards := guardStates{credentialGuard: "Unknown", deviceGuard: "Enabled"}
	for _, c := range []struct {
		updates missingUpdatesResult
		status  string
		count   *int
	}{
		{missingUpdatesResult{}, "Unknown", nil},
		{missingUpdatesResult{ok: true}, "Compliant", shared.Int(0)},
		{missingUpdatesResult{ok: true, critical: 2}, "Non-Compliant", shared.Int(2)},
	} {
		id := collectIdentityAccessControl(guards, c.updates)
		if id.PatchComplianceStatus != c.status || !reflect.DeepEqual(id.CriticalKBsMissing, c.count) ||
			id.CredentialGuardStatus != "Unknown" || id.DeviceGuardStatus != "Enabled" {
			t.Errorf("%+v: got %+v", c.updates, id)
		}
	}
}

// The Sense service is on every Windows; only an onboarded device has
// Defender for Endpoint (#726).
func TestCollectEDRInfo_MDEOnboarding(t *testing.T) {
	stubWindowsCommands(t, map[string]string{
		"sc.exe query Sense": "STATE : 4 RUNNING",
		"sc.exe qc Sense":    "START_TYPE : 3 DEMAND_START",
	})
	for _, c := range []struct {
		value    int
		readable bool
		agents   int
		state    *int
	}{
		{1, true, 1, shared.Int(1)},
		{0, true, 0, shared.Int(0)},
		{0, false, 0, nil},
	} {
		readMDEOnboarding = func() (int, bool) { return c.value, c.readable }
		got := collectEDRInfo()
		if len(got.Agents) != c.agents || !reflect.DeepEqual(got.MDEOnboardingState, c.state) {
			t.Errorf("OnboardingState %d (readable %v): got %+v", c.value, c.readable, got)
		}
	}

	// Onboarded, but its service is gone: reported as onboarded, not listed.
	stubWindowsCommands(t, nil)
	readMDEOnboarding = func() (int, bool) { return 1, true }
	if got := collectEDRInfo(); len(got.Agents) != 0 || !reflect.DeepEqual(got.MDEOnboardingState, shared.Int(1)) {
		t.Errorf("onboarded without the service: got %+v", got)
	}
}
