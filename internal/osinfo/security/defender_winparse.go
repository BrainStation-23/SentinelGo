package security

// Windows Defender settings and scan parsing (#649, #650, #651, #719). No OS suffix so it is
// tested everywhere; security_windows.go reads the data.

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

// mpPreference is what the agent reports from Get-MpPreference.
type mpPreference struct {
	cfaMode  string // controlledFolderAccessMode; "" when unknown
	asrBlock int
	asrAudit int
	asrWarn  int
}

// parseMpPreference parses the output of mpPreferenceScript
// (security_windows.go). ok is false when the output is not one JSON
// object, so the caller can fall back.
func parseMpPreference(output string) (mpPreference, bool) {
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &raw); err != nil || raw == nil {
		return mpPreference{}, false
	}
	p := mpPreference{cfaMode: controlledFolderAccessMode(raw["EnableControlledFolderAccess"])}
	p.asrBlock, p.asrAudit, p.asrWarn = countASRActions(
		raw["AttackSurfaceReductionRules_Ids"], raw["AttackSurfaceReductionRules_Actions"])
	return p, true
}

// Controlled folder access modes, from Get-MpPreference's
// EnableControlledFolderAccess.
const (
	cfaModeOff       = "off"        // 0
	cfaModeBlock     = "block"      // 1
	cfaModeAudit     = "audit"      // 2
	cfaModeBlockDisk = "block_disk" // 3: block disk modification only
	cfaModeAuditDisk = "audit_disk" // 4: audit disk modification only
)

// controlledFolderAccessMode maps EnableControlledFolderAccess to a mode.
// ConvertTo-Json gives a number, but a string is accepted too. A missing,
// null or unknown value gives "": the agent does not guess.
func controlledFolderAccessMode(v interface{}) string {
	n, ok := smallUint(v)
	if !ok {
		return ""
	}
	switch n {
	case 0:
		return cfaModeOff
	case 1:
		return cfaModeBlock
	case 2:
		return cfaModeAudit
	case 3:
		return cfaModeBlockDisk
	case 4:
		return cfaModeAuditDisk
	default:
		return ""
	}
}

// controlledFolderAccessOn reports whether the mode protects folders. Only
// full block counts: audit is not protection.
func controlledFolderAccessOn(mode string) bool {
	return mode == cfaModeBlock
}

// ASR rule actions, from AttackSurfaceReductionRules_Actions.
const (
	asrActionBlock = 1
	asrActionAudit = 2
	asrActionWarn  = 6
)

// countASRActions counts the ASR rules by action from Get-MpPreference's
// parallel AttackSurfaceReductionRules_Ids / _Actions values. ConvertTo-Json
// gives null for no rules and may give a scalar for one rule, so both are
// accepted. Extra entries in the longer array are ignored, as are entries
// with no id, an id seen before and actions other than block, audit and warn
// (0 disabled, 5 not configured).
func countASRActions(ids, actions interface{}) (block, audit, warn int) {
	idList, actList := jsonList(ids), jsonList(actions)
	seen := make(map[string]bool, len(idList))
	for i := 0; i < len(idList) && i < len(actList); i++ {
		id, _ := idList[i].(string)
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		action, ok := smallUint(actList[i])
		if !ok {
			continue
		}
		switch action {
		case asrActionBlock:
			block++
		case asrActionAudit:
			audit++
		case asrActionWarn:
			warn++
		}
	}
	return block, audit, warn
}

// countASRRegistryBlock counts the ASR rules in Block mode from `reg query`
// output of the Group Policy ASR\Rules key, where each rule is a value named
// by its id with the action as data. It is the fallback when Get-MpPreference
// fails, so it sees Group Policy rules only.
func countASRRegistryBlock(output string) int {
	count := 0
	for _, line := range strings.Split(output, "\n") {
		parts := strings.Fields(line)
		for i, p := range parts {
			if i+1 >= len(parts) {
				break
			}
			var data string
			switch {
			case strings.EqualFold(p, "REG_SZ"):
				data = parts[i+1]
			case strings.EqualFold(p, "REG_DWORD"):
				n, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(parts[i+1]), "0x"), 16, 64)
				if err != nil {
					continue
				}
				data = strconv.FormatInt(n, 10)
			default:
				continue
			}
			if data == strconv.Itoa(asrActionBlock) {
				count++
			}
			break
		}
	}
	return count
}

// smartScreenState is SmartScreen for apps and files: on, off or unknown.
type smartScreenState int

const (
	smartScreenUnknown smartScreenState = iota
	smartScreenOn
	smartScreenOff
)

// decideSmartScreen applies Windows' precedence to the SmartScreen sources:
// Group Policy EnableSmartScreen, then the MDM EnableSmartScreenInShell, then
// Explorer's SmartScreenEnabled string, which the Windows Security "Check
// apps and files" switch writes. policy and mdm are DWORDs, -1 when not set;
// explorer is "" when not set. With nothing set the state is unknown: Windows
// defaults to on, but that is not confirmed for every release.
func decideSmartScreen(policy, mdm int, explorer string) smartScreenState {
	for _, dword := range []int{policy, mdm} {
		switch {
		case dword == 0:
			return smartScreenOff
		case dword > 0:
			return smartScreenOn
		}
	}
	switch strings.ToLower(strings.TrimSpace(explorer)) {
	case "off":
		return smartScreenOff
	case "warn", "requireadmin", "block", "prompt":
		return smartScreenOn
	}
	return smartScreenUnknown
}

// boolPtr converts the state to the reported value: nil when unknown, so the
// field is left out rather than reported off.
func (s smartScreenState) boolPtr() *bool {
	switch s {
	case smartScreenOn:
		on := true
		return &on
	case smartScreenOff:
		off := false
		return &off
	default:
		return nil
	}
}

// jsonList returns v as a list: nil for null, v itself for an array, and a
// one-element list for a scalar.
func jsonList(v interface{}) []interface{} {
	switch t := v.(type) {
	case nil:
		return nil
	case []interface{}:
		return t
	default:
		return []interface{}{t}
	}
}

// smallUint reads a non-negative integer from a decoded JSON number or a
// numeric string.
func smallUint(v interface{}) (int, bool) {
	switch t := v.(type) {
	case float64:
		if t < 0 || t > math.MaxInt32 || t != math.Trunc(t) {
			return 0, false
		}
		return int(t), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// defenderScanInfo builds the scan summary from Get-MpComputerStatus: the
// later of the last full and quick scans, and "Clean" only when there was a
// scan and the threat history could be read (threatsRead).
func defenderScanInfo(status map[string]interface{}, threats []shared.ThreatDetails, threatsRead bool) shared.SecurityScanInfo {
	scan := shared.SecurityScanInfo{LastScanTime: stateUnknown, ScanType: stateUnknown, ScanResult: stateUnknown, RecentThreats: threats}
	full, fullOK := parsePSDate(status["FullScanEndTime"])
	quick, quickOK := parsePSDate(status["QuickScanEndTime"])
	switch {
	case fullOK && (!quickOK || !quick.After(full)):
		scan.LastScanTime, scan.ScanType = shared.ISOTime(full), "Full Scan"
	case quickOK:
		scan.LastScanTime, scan.ScanType = shared.ISOTime(quick), "Quick Scan"
	}
	switch {
	case len(threats) > 0:
		scan.ScanResult = "Threats Detected"
	case threatsRead && (fullOK || quickOK):
		scan.ScanResult = "Clean"
	}
	return scan
}

// psDate matches Windows PowerShell's JSON dates: "/Date(1791417600000)/",
// milliseconds since 1970 in UTC, sometimes with a "+0600" display offset.
var psDate = regexp.MustCompile(`^/Date\((-?\d+)(?:[+-]\d{4})?\)/$`)

// parsePSDate reads a DateTime printed by ConvertTo-Json: "/Date(ms)/" from
// Windows PowerShell 5.1, ISO 8601 from PowerShell 7, or either as the
// "value" of an object, which 5.1 prints for a date with extra properties.
// ok is false for null, anything else, and .NET's or FILETIME's zero date
// (years 1 and 1601), which Defender gives when no scan has run.
func parsePSDate(v interface{}) (time.Time, bool) {
	if obj, ok := v.(map[string]interface{}); ok {
		v = obj["value"]
	}
	s, _ := v.(string)
	s = strings.TrimSpace(s)
	var t time.Time
	if m := psDate.FindStringSubmatch(s); m != nil {
		ms, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return time.Time{}, false
		}
		t = time.UnixMilli(ms)
	} else {
		var err error
		if t, err = time.Parse(time.RFC3339Nano, s); err != nil {
			// A DateTime of unspecified kind has no offset; it is local time.
			if t, err = time.ParseInLocation("2006-01-02T15:04:05.999999999", s, time.Local); err != nil {
				return time.Time{}, false
			}
		}
	}
	return t.UTC(), t.UTC().Year() > 1970
}
