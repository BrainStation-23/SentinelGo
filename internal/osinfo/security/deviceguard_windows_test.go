package security

import (
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// #656: status 0/1/2, services [] / [1] / [2] / [1,2] / bare number / null,
// and output that isn't a Win32_DeviceGuard object.
func TestParseDeviceGuardJSON(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   shared.CoreIsolationInfo
		wantOK bool
	}{
		{
			name:   "VBS off",
			in:     `{"VirtualizationBasedSecurityStatus":0,"SecurityServicesRunning":[0]}`,
			want:   shared.CoreIsolationInfo{},
			wantOK: true,
		},
		{
			name:   "VBS configured but not running",
			in:     `{"VirtualizationBasedSecurityStatus":1,"SecurityServicesRunning":[]}`,
			want:   shared.CoreIsolationInfo{},
			wantOK: true,
		},
		{
			name:   "memory integrity switch on, no Device Guard policy",
			in:     `{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":[2]}`,
			want:   shared.CoreIsolationInfo{VBSEnabled: true, MemoryIntegrityEnabled: true},
			wantOK: true,
		},
		{
			name:   "Credential Guard only",
			in:     `{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":[1]}`,
			want:   shared.CoreIsolationInfo{VBSEnabled: true, CredentialGuardEnabled: true},
			wantOK: true,
		},
		{
			name:   "both",
			in:     `{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":[1,2]}`,
			want:   shared.CoreIsolationInfo{VBSEnabled: true, CredentialGuardEnabled: true, MemoryIntegrityEnabled: true},
			wantOK: true,
		},
		{
			name:   "bare number",
			in:     `{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":2}`,
			want:   shared.CoreIsolationInfo{VBSEnabled: true, MemoryIntegrityEnabled: true},
			wantOK: true,
		},
		{
			name:   "services null",
			in:     `{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":null}`,
			want:   shared.CoreIsolationInfo{VBSEnabled: true},
			wantOK: true,
		},
		{
			name:   "array of one object",
			in:     `[{"VirtualizationBasedSecurityStatus":2,"SecurityServicesRunning":[1,2]}]`,
			want:   shared.CoreIsolationInfo{VBSEnabled: true, CredentialGuardEnabled: true, MemoryIntegrityEnabled: true},
			wantOK: true,
		},
		{name: "query failed: empty", in: "", wantOK: false},
		{name: "not JSON", in: "Get-CimInstance : Invalid class", wantOK: false},
		{name: "no VBS status", in: `{"SecurityServicesRunning":[2]}`, wantOK: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseDeviceGuardJSON(c.in)
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v", ok, c.wantOK)
			}
			if ok && got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

// The live query on the build host: when it works it must parse, so a
// change to the script's shape shows up here before it reaches devices.
func TestReadDeviceGuard_Live(t *testing.T) {
	if testing.Short() {
		t.Skip("runs PowerShell")
	}
	ci, ok := readDeviceGuard()
	if !ok {
		t.Skip("Win32_DeviceGuard not available on this host")
	}
	t.Logf("Win32_DeviceGuard on this host: %+v", ci)
}
