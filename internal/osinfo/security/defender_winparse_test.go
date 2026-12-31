package security

import (
	"encoding/json"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func TestControlledFolderAccessMode(t *testing.T) {
	cases := []struct {
		name string
		in   interface{}
		mode string
		on   bool
	}{
		{"0 off", float64(0), cfaModeOff, false},
		{"1 block", float64(1), cfaModeBlock, true},
		{"2 audit", float64(2), cfaModeAudit, false},
		{"3 block disk", float64(3), cfaModeBlockDisk, false},
		{"4 audit disk", float64(4), cfaModeAuditDisk, false},
		{"string 1", "1", cfaModeBlock, true},
		{"null", nil, "", false},
		{"unknown 6", float64(6), "", false},
		{"negative", float64(-1), "", false},
		{"fraction", 1.5, "", false},
		{"non-numeric string", "Enabled", "", false},
		{"bool", true, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mode := controlledFolderAccessMode(c.in)
			if mode != c.mode {
				t.Errorf("mode = %q, want %q", mode, c.mode)
			}
			if on := controlledFolderAccessOn(mode); on != c.on {
				t.Errorf("on = %v, want %v", on, c.on)
			}
		})
	}
}

func TestParseMpPreference(t *testing.T) {
	const (
		idA = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"
		idB = "d4f940ab-401b-4efc-aadc-ad5f3c50688a"
		idC = "3b576869-a4ec-4529-8536-b80a7769e899"
		idD = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"
	)
	cases := []struct {
		name   string
		output string
		ok     bool
		want   mpPreference
	}{
		{
			name:   "no rules, controlled folder access off",
			output: `{"EnableControlledFolderAccess":0,"AttackSurfaceReductionRules_Ids":null,"AttackSurfaceReductionRules_Actions":null}`,
			ok:     true,
			want:   mpPreference{cfaMode: cfaModeOff},
		},
		{
			name:   "one rule as scalars",
			output: `{"EnableControlledFolderAccess":1,"AttackSurfaceReductionRules_Ids":"` + idA + `","AttackSurfaceReductionRules_Actions":1}`,
			ok:     true,
			want:   mpPreference{cfaMode: cfaModeBlock, asrBlock: 1},
		},
		{
			name:   "one rule as one-element arrays, audit",
			output: `{"EnableControlledFolderAccess":2,"AttackSurfaceReductionRules_Ids":["` + idA + `"],"AttackSurfaceReductionRules_Actions":[2]}`,
			ok:     true,
			want:   mpPreference{cfaMode: cfaModeAudit, asrAudit: 1},
		},
		{
			name: "mixed actions 0/1/2/6",
			output: `{"EnableControlledFolderAccess":null,"AttackSurfaceReductionRules_Ids":["` + idA + `","` + idB + `","` + idC + `","` + idD +
				`"],"AttackSurfaceReductionRules_Actions":[0,1,2,6]}`,
			ok:   true,
			want: mpPreference{asrBlock: 1, asrAudit: 1, asrWarn: 1},
		},
		{
			name: "more ids than actions: the extra is ignored",
			output: `{"AttackSurfaceReductionRules_Ids":["` + idA + `","` + idB + `","` + idC +
				`"],"AttackSurfaceReductionRules_Actions":[1,1]}`,
			ok:   true,
			want: mpPreference{asrBlock: 2},
		},
		{
			name:   "more actions than ids: the extra is ignored",
			output: `{"AttackSurfaceReductionRules_Ids":["` + idA + `"],"AttackSurfaceReductionRules_Actions":[1,1,1]}`,
			ok:     true,
			want:   mpPreference{asrBlock: 1},
		},
		{
			name: "string actions and a repeated id",
			output: `{"AttackSurfaceReductionRules_Ids":["` + idA + `","` + idA + `","` + idB +
				`"],"AttackSurfaceReductionRules_Actions":["1","1","1"]}`,
			ok:   true,
			want: mpPreference{asrBlock: 2},
		},
		{name: "empty output", output: "", ok: false},
		{name: "not an object", output: `[1,2]`, ok: false},
		{name: "null", output: `null`, ok: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseMpPreference(c.output)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestCountASRRegistryBlock(t *testing.T) {
	output := `
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules
    9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2    REG_SZ    1
    d4f940ab-401b-4efc-aadc-ad5f3c50688a    REG_SZ    0
    3b576869-a4ec-4529-8536-b80a7769e899    REG_SZ    2
    75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84    REG_SZ    6
    26190899-1602-49e8-8b27-eb1d0a1ce869    REG_DWORD    0x1
    e6db77e5-3df2-4cf1-b95a-636979351e5b    REG_SZ    10
`
	if got := countASRRegistryBlock(output); got != 2 {
		t.Errorf("count = %d, want 2 (only block)", got)
	}
	if got := countASRRegistryBlock(""); got != 0 {
		t.Errorf("empty output: count = %d, want 0", got)
	}
}

func TestDecideSmartScreen(t *testing.T) {
	const unset = -1
	cases := []struct {
		name     string
		policy   int
		mdm      int
		explorer string
		want     smartScreenState
	}{
		{"explorer Warn", unset, unset, "Warn", smartScreenOn},
		{"explorer RequireAdmin", unset, unset, "RequireAdmin", smartScreenOn},
		{"explorer Block", unset, unset, "Block", smartScreenOn},
		{"explorer Off", unset, unset, "Off", smartScreenOff},
		{"explorer lower case", unset, unset, "off", smartScreenOff},
		{"policy 0 overrides explorer Warn", 0, unset, "Warn", smartScreenOff},
		{"policy 1 overrides explorer Off", 1, unset, "Off", smartScreenOn},
		{"policy overrides MDM", 0, 1, "", smartScreenOff},
		{"MDM on with explorer missing", unset, 1, "", smartScreenOn},
		{"MDM off overrides explorer Warn", unset, 0, "Warn", smartScreenOff},
		{"nothing set", unset, unset, "", smartScreenUnknown},
		{"unknown explorer string", unset, unset, "Sometimes", smartScreenUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decideSmartScreen(c.policy, c.mdm, c.explorer); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestSmartScreenStateJSON(t *testing.T) {
	type wrap struct {
		V *bool `json:"smart_screen_enabled,omitempty"`
	}
	for state, want := range map[smartScreenState]string{
		smartScreenOn:      `{"smart_screen_enabled":true}`,
		smartScreenOff:     `{"smart_screen_enabled":false}`,
		smartScreenUnknown: `{}`,
	} {
		b, err := json.Marshal(wrap{V: state.boolPtr()})
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != want {
			t.Errorf("state %v: got %s, want %s", state, b, want)
		}
	}
}

// Get-MpComputerStatus names its scan times QuickScanEndTime and
// FullScanEndTime (#719). Windows PowerShell 5.1 prints dates as /Date(ms)/,
// PowerShell 7 as ISO 8601; a scan that never ran is null or the year 1601.
func TestDefenderScanInfo(t *testing.T) {
	threat := []shared.ThreatDetails{{ThreatName: "EICAR"}}
	cases := []struct {
		name    string
		json    string
		threats []shared.ThreatDetails
		read    bool
		want    [3]string // time, type, result
	}{
		{"PowerShell 5.1", `{"QuickScanEndTime":"\/Date(1791417600000)\/","FullScanEndTime":null}`, nil, true,
			[3]string{"2026-10-08T00:00:00Z", "Quick Scan", "Clean"}},
		{"PowerShell 7", `{"QuickScanEndTime":"2026-10-08T06:00:00.123+06:00","FullScanEndTime":"1601-01-01T00:00:00Z"}`, nil, true,
			[3]string{"2026-10-08T00:00:00Z", "Quick Scan", "Clean"}},
		{"the later scan wins", `{"QuickScanEndTime":"\/Date(1791417600000)\/","FullScanEndTime":"\/Date(1791504000000)\/"}`, nil, true,
			[3]string{"2026-10-09T00:00:00Z", "Full Scan", "Clean"}},
		{"a later quick scan", `{"QuickScanEndTime":"\/Date(1791504000000)\/","FullScanEndTime":"\/Date(1791417600000)\/"}`, nil, true,
			[3]string{"2026-10-09T00:00:00Z", "Quick Scan", "Clean"}},
		{"decorated date", `{"QuickScanEndTime":{"value":"\/Date(1791417600000+0600)\/","DisplayHint":2}}`, nil, true,
			[3]string{"2026-10-08T00:00:00Z", "Quick Scan", "Clean"}},
		{"never scanned", `{"QuickScanEndTime":null,"FullScanEndTime":"\/Date(-11644473600000)\/"}`, nil, true,
			[3]string{"Unknown", "Unknown", "Unknown"}},
		{"threat history unreadable", `{"QuickScanEndTime":"\/Date(1791417600000)\/"}`, nil, false,
			[3]string{"2026-10-08T00:00:00Z", "Quick Scan", "Unknown"}},
		{"threats", `{"QuickScanEndTime":null}`, threat, true, [3]string{"Unknown", "Unknown", "Threats Detected"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(c.json), &raw); err != nil {
				t.Fatal(err)
			}
			got := defenderScanInfo(raw, c.threats, c.read)
			if [3]string{got.LastScanTime, got.ScanType, got.ScanResult} != c.want {
				t.Errorf("got %+v, want %v", got, c.want)
			}
		})
	}
}
