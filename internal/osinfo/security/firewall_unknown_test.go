package security

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// fwOn renders a FirewallEnabled value for test messages.
func fwOn(v *bool) string {
	switch {
	case v == nil:
		return "unknown"
	case *v:
		return "true"
	default:
		return "false"
	}
}

func TestCollectFirewallSecurityStates(t *testing.T) {
	cases := []struct {
		name     string
		profiles []shared.FirewallProfile
		want     string
	}{
		{"no data is unknown, not disabled", nil, "Unknown"},
		{"empty list is unknown", []shared.FirewallProfile{}, "Unknown"},
		{"all profiles off", []shared.FirewallProfile{{Name: "Public", Enabled: false}}, "Disabled"},
		{"some on", []shared.FirewallProfile{{Name: "Domain", Enabled: true}, {Name: "Public", Enabled: false}}, "Partially Enabled"},
		{"all on", []shared.FirewallProfile{{Name: "Domain", Enabled: true}, {Name: "Public", Enabled: true}}, "Enabled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := collectFirewallSecurity(c.profiles).FirewallState; got != c.want {
				t.Errorf("FirewallState = %q, want %q", got, c.want)
			}
		})
	}
}

func TestFirewallEnabledReport(t *testing.T) {
	if got := firewallEnabledReport(nil); got != nil {
		t.Errorf("no profiles: got %s, want unknown (nil)", fwOn(got))
	}
	off := []shared.FirewallProfile{{Name: "Public", Enabled: false}}
	if got := firewallEnabledReport(off); got == nil || *got {
		t.Errorf("all off: got %s, want false", fwOn(got))
	}
	on := []shared.FirewallProfile{{Name: "Public", Enabled: false}, {Name: "Private", Enabled: true}}
	if got := firewallEnabledReport(on); got == nil || !*got {
		t.Errorf("one on: got %s, want true", fwOn(got))
	}
}

func TestResolveWindowsFirewallProfiles(t *testing.T) {
	probe := winFirewall{Profiles: []winFwProfile{
		{Name: "Domain", Enabled: true},
		{Name: "Private", Enabled: true},
		{Name: "Public", Enabled: false},
	}}
	fromProbe := []shared.FirewallProfile{
		{Name: "Domain", Enabled: true},
		{Name: "Private", Enabled: true},
		{Name: "Public", Enabled: false},
	}
	netsh := []shared.FirewallProfile{{Name: "Domain", Enabled: false}}

	t.Run("netsh result is kept", func(t *testing.T) {
		if got := resolveWindowsFirewallProfiles(netsh, probe, true); !reflect.DeepEqual(got, netsh) {
			t.Errorf("got %+v, want netsh %+v", got, netsh)
		}
	})
	t.Run("netsh failure uses the PowerShell probe", func(t *testing.T) {
		if got := resolveWindowsFirewallProfiles(nil, probe, true); !reflect.DeepEqual(got, fromProbe) {
			t.Errorf("got %+v, want %+v", got, fromProbe)
		}
	})
	t.Run("both probes failed stays unknown", func(t *testing.T) {
		if got := resolveWindowsFirewallProfiles(nil, winFirewall{}, false); got != nil {
			t.Errorf("got %+v, want nil", got)
		}
		if fw := collectFirewallSecurity(resolveWindowsFirewallProfiles(nil, winFirewall{}, false)); fw.FirewallState != "Unknown" {
			t.Errorf("FirewallState = %q, want Unknown", fw.FirewallState)
		}
	})
}

// An unread firewall state must reach the server as a missing key, not false.
func TestFirewallEnabledJSON(t *testing.T) {
	off := false
	for _, c := range []struct {
		v    *bool
		want bool // key present
	}{{nil, false}, {&off, true}} {
		data, err := json.Marshal(shared.SecurityInfo{FirewallEnabled: c.v})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(data), `"firewall_enabled":false`); got != c.want {
			t.Errorf("%s: firewall_enabled sent as false = %v, want %v", fwOn(c.v), got, c.want)
		}
	}
}

func TestFirewallRecommendation(t *testing.T) {
	const rec = "Enable host firewall protection."
	for state, want := range map[string]bool{"Unknown": false, "Disabled": true, "Partially Enabled": true, "Enabled": false} {
		s := generatePostureSummary(shared.FirewallSecurityInfo{FirewallState: state}, shared.AntivirusProtectionInfo{},
			shared.EDRXDRDetectionInfo{}, shared.DeviceEncryptionInfo{}, shared.HardwareSecurityInfo{},
			shared.IdentityAccessControlInfo{}, shared.NetworkExposureAccessInfo{})
		if got := slices.Contains(s.Recommendations, rec); got != want {
			t.Errorf("%s: recommended = %v, want %v", state, got, want)
		}
	}
}
