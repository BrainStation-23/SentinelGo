package security

// Parsers and decisions for the Windows security collectors. No OS suffix so
// they are tested everywhere; the *_windows.go files read the raw values.

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

var (
	bdePercent    = regexp.MustCompile(`percentage encrypted:\s*(\d+(?:[.,]\d+)?)\s*%`)
	bdeProtection = regexp.MustCompile(`protection status:\s*protection (on|off)`)
	bdeNextVolume = regexp.MustCompile(`(?m)^volume [a-z]:`)
)

// parseManageBDE reads the system volume's state from `manage-bde -status`,
// given as lowercase or not. allVolumes says the output lists every volume,
// so only the section marked "[OS Volume]" counts. What isn't found, e.g. in
// localised output, stays "Unknown".
//
// The recovery key is always "Unknown": manage-bde doesn't say whether a key
// was escrowed, and a policy that asks for it isn't proof that it was (#729).
func parseManageBDE(output string, allVolumes bool) shared.DeviceEncryptionInfo {
	enc := unknownDeviceEncryption()
	out := strings.ToLower(strings.ReplaceAll(output, "\r", ""))
	if allVolumes {
		_, section, ok := strings.Cut(out, "[os volume]")
		if !ok {
			return enc
		}
		if next := bdeNextVolume.FindStringIndex(section); next != nil {
			section = section[:next[0]]
		}
		out = section
	}
	if strings.Contains(out, "bitlocker version") {
		enc.EncryptionProvider = "BitLocker"
	}
	if m := bdePercent.FindStringSubmatch(out); m != nil {
		if pct, err := strconv.ParseFloat(strings.Replace(m[1], ",", ".", 1), 64); err == nil {
			switch {
			case pct >= 100:
				enc.EncryptionStatus = "Encrypted"
			case pct > 0:
				enc.EncryptionStatus = "Partially Encrypted"
			default:
				enc.EncryptionStatus = "Unencrypted"
			}
		}
	}
	if m := bdeProtection.FindStringSubmatch(out); m != nil {
		enc.ProtectionStatus = "Disabled"
		if m[1] == "on" {
			enc.ProtectionStatus = "Enabled"
		}
	}
	return enc
}

// windowsTPM reads the Win32_Tpm query's output. The class has no instance
// on a machine without a TPM, so a query that worked and printed nothing
// means "Unsupported"; one that failed (ok false) means nothing.
func windowsTPM(output string, ok bool) (status, version string) {
	if !ok {
		return stateUnknown, stateUnknown
	}
	if strings.TrimSpace(output) == "" {
		return "Unsupported", "None"
	}
	status, version = stateUnknown, stateUnknown
	var raw struct {
		Enabled     *bool  `json:"IsEnabled_InitialValue"`
		SpecVersion string `json:"SpecVersion"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(output)), &raw) != nil {
		return status, version
	}
	if raw.Enabled != nil {
		status = "Disabled"
		if *raw.Enabled {
			status = "Enabled"
		}
	}
	// "2.0, 0, 1.59": the specification version comes first.
	if v, _, _ := strings.Cut(raw.SpecVersion, ","); strings.TrimSpace(v) != "" {
		version = strings.TrimSpace(v)
	}
	return status, version
}

// uacStatus maps EnableLUA and ConsentPromptBehaviorAdmin (-1 when absent)
// to the reported UAC state. UAC is off when EnableLUA is 0 and unknown when
// it can't be read. The slider's "Never notify" notch leaves EnableLUA = 1
// but sets ConsentPromptBehaviorAdmin = 0, so admin apps elevate silently:
// that is reported as Disabled too (#654). A missing
// ConsentPromptBehaviorAdmin is Windows' default, 5 (prompt for consent).
func uacStatus(enableLUA, consentAdmin int) string {
	switch {
	case enableLUA < 0:
		return stateUnknown
	case enableLUA != 1 || consentAdmin == 0:
		return "Disabled"
	default:
		return "Enabled"
	}
}

// registrySwitch maps a DWORD on/off setting (-1 when absent) to a state.
func registrySwitch(v int) string {
	switch {
	case v < 0:
		return stateUnknown
	case v == 1:
		return "Enabled"
	default:
		return "Disabled"
	}
}

func onOff(on bool) string {
	if on {
		return "Enabled"
	}
	return "Disabled"
}

// mdeOnboarding decides whether Microsoft Defender for Endpoint is present
// (#726). Its Sense service comes with every recent Windows, so only the
// OnboardingState registry value says whether the device reports to it.
// state is what to send: nil when the value couldn't be read, or when there
// is neither the service nor an onboarded device.
func mdeOnboarding(senseInstalled bool, value int, readable bool) (onboarded bool, state *int) {
	if !readable {
		return false, nil
	}
	onboarded = value == 1
	if !onboarded && !senseInstalled {
		return false, nil
	}
	if onboarded {
		return true, shared.Int(1)
	}
	return false, shared.Int(0)
}

// timeSyncMaxAge is how old the last successful synchronisation may be for
// time sync to count as working (#724).
const timeSyncMaxAge = 7 * 24 * time.Hour

// w32tmStatus is what `w32tm /query /status` says about synchronisation.
type w32tmStatus struct {
	read        bool
	lastSuccess time.Time // zero when the clock was never synchronised
}

var w32tmLastSync = regexp.MustCompile(`(?im)^\s*Last Successful Sync Time:\s*(.*?)\s*$`)

// parseW32tmStatus parses `w32tm /query /status`. The time is printed in the
// account's short date format (shortDate, e.g. "M/d/yyyy") and local time.
// Output in another language, or a date that can't be read for certain, is
// not read.
func parseW32tmStatus(out, shortDate string, now time.Time) w32tmStatus {
	m := w32tmLastSync.FindStringSubmatch(out)
	if m == nil {
		return w32tmStatus{}
	}
	if strings.EqualFold(m[1], "unspecified") {
		return w32tmStatus{read: true}
	}
	t, ok := parseWindowsDateTime(m[1], shortDate, now.Location())
	// A sync can't be in the future: allow only for a clock being set back.
	if !ok || t.After(now.Add(24*time.Hour)) {
		return w32tmStatus{}
	}
	return w32tmStatus{read: true, lastSuccess: t}
}

var (
	windowsNumbers = regexp.MustCompile(`\d+`)
	windowsAMPM    = regexp.MustCompile(`(?i)\d[^\d]*?([ap])\.?\s?m\.?[^\d]*$`)
)

// parseWindowsDateTime parses a numeric date in the order of the .NET short
// date pattern, followed by h:mm:ss with or without AM/PM.
func parseWindowsDateTime(s, shortDate string, loc *time.Location) (time.Time, bool) {
	order := windowsDateOrder(shortDate)
	nums := windowsNumbers.FindAllString(s, -1)
	if len(order) != 3 || len(nums) != 6 {
		return time.Time{}, false
	}
	n := make([]int, len(nums))
	for i, v := range nums {
		var err error
		if n[i], err = strconv.Atoi(v); err != nil {
			return time.Time{}, false
		}
	}
	date := map[byte]int{order[0]: n[0], order[1]: n[1], order[2]: n[2]}
	year, hour := date['y'], n[3]
	if year < 100 {
		year += 2000
	}
	if m := windowsAMPM.FindStringSubmatch(s); m != nil {
		if hour < 1 || hour > 12 {
			return time.Time{}, false
		}
		hour = hour24(hour, strings.EqualFold(m[1], "p"))
	}
	t := time.Date(year, time.Month(date['M']), date['d'], hour, n[4], n[5], 0, loc)
	// time.Date rolls 31/02 over; such a date was misread. The hour isn't
	// compared: one skipped by daylight saving is moved legitimately.
	if t.Year() != year || int(t.Month()) != date['M'] || t.Day() != date['d'] || hour > 23 || n[4] > 59 || n[5] > 59 {
		return time.Time{}, false
	}
	return t, true
}

// windowsDateOrder returns the order of day, month and year in a .NET short
// date pattern as "dMy" letters; nil when it writes one of them as a name.
func windowsDateOrder(shortDate string) []byte {
	if strings.Contains(shortDate, "MMM") || strings.Contains(shortDate, "ddd") {
		return nil
	}
	var order []byte
	for i := 0; i < len(shortDate); i++ {
		if c := shortDate[i]; strings.IndexByte("dMy", c) >= 0 && !slices.Contains(order, c) {
			order = append(order, c)
		}
	}
	return order
}

// hour24 turns an hour of the 12-hour clock into one of the 24-hour clock.
func hour24(hour int, pm bool) int {
	hour %= 12
	if pm {
		hour += 12
	}
	return hour
}
