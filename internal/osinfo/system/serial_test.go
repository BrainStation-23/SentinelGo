package system

import (
	"errors"
	"testing"
)

func TestIsPlaceholderSerial(t *testing.T) {
	placeholders := []string{
		"", "   ", "Default string", "DEFAULT STRING", "To Be Filled By O.E.M.",
		"To be filled by O.E.M.", "No Asset Tag", "System Serial Number",
		"Not Specified", "0123456789", "0", "00000000", "0000-0000", " None ",
		"N/A", "Chassis Serial Number", "Base Board Serial Number",
	}
	for _, v := range placeholders {
		if !IsPlaceholderSerial(v) {
			t.Errorf("IsPlaceholderSerial(%q) = false, want true", v)
		}
	}
	real := []string{"5CG1234XYZ", "PF2ABCDE", "C02XL0GZJGH5", "IT-00042", "1000"}
	for _, v := range real {
		if IsPlaceholderSerial(v) {
			t.Errorf("IsPlaceholderSerial(%q) = true, want false", v)
		}
	}
}

func TestFirstRealIdentifier(t *testing.T) {
	cases := map[string]string{
		"":                              "",
		"No Asset Tag\r\n":              "",
		"Default string\r\nIT-0042\r\n": "IT-0042",
		"  IT-0042  ":                   "IT-0042",
		"00000000":                      "",
	}
	for in, want := range cases {
		if got := firstRealIdentifier(in); got != want {
			t.Errorf("firstRealIdentifier(%q) = %q, want %q", in, got, want)
		}
	}
}

func stubHostname(t *testing.T, h string) {
	t.Helper()
	old := hostnameFunc
	hostnameFunc = func() (string, error) { return h, nil }
	t.Cleanup(func() { hostnameFunc = old })
}

func val(v string) func() (string, error) { return func() (string, error) { return v, nil } }
func fail() func() (string, error) {
	return func() (string, error) { return "", errors.New("unavailable") }
}

// Each source path: the first candidate with a real serial wins and names
// its source; placeholders and errors move on; nothing gives the hostname.
func TestPickSerial(t *testing.T) {
	stubHostname(t, "HOST-1")
	cases := []struct {
		name       string
		cands      []serialCandidate
		wantSerial string
		wantSource string
	}{
		{"bios", []serialCandidate{
			{SerialSourceBIOS, val(" 5CG1234XYZ\r\n")},
			{SerialSourceSystemProduct, val("OTHER")},
		}, "5CG1234XYZ", SerialSourceBIOS},
		{"system_product after placeholder bios", []serialCandidate{
			{SerialSourceBIOS, val("To be filled by O.E.M.")},
			{SerialSourceSystemProduct, val("PROD-1")},
			{SerialSourceBaseboard, val("BOARD-1")},
		}, "PROD-1", SerialSourceSystemProduct},
		{"baseboard after errors", []serialCandidate{
			{SerialSourceBIOS, fail()},
			{SerialSourceSystemProduct, val("Default string")},
			{SerialSourceBaseboard, val("BOARD-1")},
		}, "BOARD-1", SerialSourceBaseboard},
		{"dmi_product", []serialCandidate{
			{SerialSourceDMIProduct, val("PF2ABCDE\n")},
		}, "PF2ABCDE", SerialSourceDMIProduct},
		{"dmi_chassis", []serialCandidate{
			{SerialSourceDMIProduct, val("0123456789")},
			{SerialSourceDMIChassis, val("CH-9")},
		}, "CH-9", SerialSourceDMIChassis},
		{"dmi_board", []serialCandidate{
			{SerialSourceDMIProduct, fail()},
			{SerialSourceDMIChassis, val("Not Specified")},
			{SerialSourceDMIBoard, val("BD-7")},
		}, "BD-7", SerialSourceDMIBoard},
		{"dmidecode", []serialCandidate{
			{SerialSourceDMIProduct, fail()},
			{SerialSourceDmidecode, val("DMI-1\n")},
		}, "DMI-1", SerialSourceDmidecode},
		{"machine_id", []serialCandidate{
			{SerialSourceDmidecode, fail()},
			{SerialSourceMachineID, val("4c4c4544004b3510804ab4c04f4e3232\n")},
		}, "4c4c4544004b3510804ab4c04f4e3232", SerialSourceMachineID},
		{"sp_hardware", []serialCandidate{
			{SerialSourceSPHardware, val("C02XL0GZJGH5")},
			{SerialSourceIoreg, val("OTHER")},
		}, "C02XL0GZJGH5", SerialSourceSPHardware},
		{"ioreg", []serialCandidate{
			{SerialSourceSPHardware, val("")},
			{SerialSourceIoreg, val("C02XL0GZJGH5")},
		}, "C02XL0GZJGH5", SerialSourceIoreg},
		{"hostname: all placeholders", []serialCandidate{
			{SerialSourceBIOS, val("System Serial Number")},
			{SerialSourceSystemProduct, val("0000000000")},
			{SerialSourceBaseboard, fail()},
		}, "HOST-1", SerialSourceHostname},
		{"hostname: no candidates", nil, "HOST-1", SerialSourceHostname},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, src := pickSerial(c.cands)
			if s != c.wantSerial || src != c.wantSource {
				t.Errorf("pickSerial = (%q, %q), want (%q, %q)", s, src, c.wantSerial, c.wantSource)
			}
		})
	}
}
