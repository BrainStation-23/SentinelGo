package security

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

func bdeVolume(name, kind, percent, protection string) string {
	return "Volume " + name + ": [Disk]\r\n[" + kind + " Volume]\r\n\r\n" +
		"    Size:                 237.87 GB\r\n    BitLocker Version:    2.0\r\n" +
		"    Conversion Status:    Used Space Only Encrypted\r\n    Percentage Encrypted: " + percent + "%\r\n" +
		"    Encryption Method:    XTS-AES 128\r\n    Protection Status:    Protection " + protection + "\r\n    Lock Status:          Unlocked\r\n\r\n"
}

func TestParseManageBDE(t *testing.T) {
	const header = "BitLocker Drive Encryption: Configuration Tool version 10.0.26100\r\nCopyright (C) 2013 Microsoft Corporation. All rights reserved.\r\n\r\n"
	cases := []struct {
		name                         string
		out                          string
		all                          bool
		status, protection, provider string
	}{
		{"encrypted", header + bdeVolume("C", "OS", "100.0", "On"), false, "Encrypted", "Enabled", "BitLocker"},
		{"suspended", header + bdeVolume("C", "OS", "100.0", "Off"), false, "Encrypted", "Disabled", "BitLocker"},
		{"0% is unencrypted (#729)", header + bdeVolume("C", "OS", "0.0", "Off"), false, "Unencrypted", "Disabled", "BitLocker"},
		{"encrypting", header + bdeVolume("C", "OS", "41.7", "Off"), false, "Partially Encrypted", "Disabled", "BitLocker"},
		{"just started", header + bdeVolume("C", "OS", "0,1", "Off"), false, "Partially Encrypted", "Disabled", "BitLocker"},
		{"all volumes: the system volume decides", header + bdeVolume("D", "Data", "100.0", "On") + bdeVolume("C", "OS", "0.0", "Off") + bdeVolume("E", "Data", "100.0", "On"),
			true, "Unencrypted", "Disabled", "BitLocker"},
		{"all volumes without a system volume", header + bdeVolume("D", "Data", "100.0", "On"), true, "Unknown", "Unknown", "Unknown"},
		{"another language", "Laufwerk \"C:\" [OS]\r\n    Verschlüsselt (Prozent): 100,0 %\r\n", false, "Unknown", "Unknown", "Unknown"},
		{"no output", "", false, "Unknown", "Unknown", "Unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseManageBDE(c.out, c.all)
			want := shared.DeviceEncryptionInfo{EncryptionStatus: c.status, ProtectionStatus: c.protection, EncryptionProvider: c.provider, RecoveryKeyBackupStatus: "Unknown"}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestWindowsTPM(t *testing.T) {
	cases := []struct {
		name            string
		out             string
		ok              bool
		status, version string
	}{
		{"query fails", "", false, "Unknown", "Unknown"},
		{"no TPM", "\r\n", true, "Unsupported", "None"},
		{"enabled", `{"IsEnabled_InitialValue":true,"SpecVersion":"2.0, 0, 1.59"}`, true, "Enabled", "2.0"},
		{"off", `{"IsEnabled_InitialValue":false,"SpecVersion":"1.2, 2, 3"}`, true, "Disabled", "1.2"},
		{"state not reported", `{"IsEnabled_InitialValue":null,"SpecVersion":null}`, true, "Unknown", "Unknown"},
		{"not JSON", "Access denied", true, "Unknown", "Unknown"},
	}
	for _, c := range cases {
		if s, v := windowsTPM(c.out, c.ok); s != c.status || v != c.version {
			t.Errorf("%s: got %q %q, want %q %q", c.name, s, v, c.status, c.version)
		}
	}
}

func TestUacStatus(t *testing.T) {
	cases := []struct {
		lua, consent int
		want         string
	}{
		{1, 0, "Disabled"}, // slider at "Never notify"
		{1, 2, "Enabled"},  // "Always notify"
		{1, 5, "Enabled"},  // default
		{1, -1, "Enabled"}, // missing → Windows default 5
		{0, 0, "Disabled"},
		{0, 2, "Disabled"},
		{0, 5, "Disabled"},
		{0, -1, "Disabled"},
		{-1, 5, "Unknown"}, // EnableLUA unreadable (#714)
		{-1, 0, "Unknown"},
	}
	for _, c := range cases {
		if got := uacStatus(c.lua, c.consent); got != c.want {
			t.Errorf("uacStatus(%d, %d) = %q, want %q", c.lua, c.consent, got, c.want)
		}
	}
}

func TestRegistrySwitch(t *testing.T) {
	for v, want := range map[int]string{-1: "Unknown", 0: "Disabled", 1: "Enabled"} {
		if got := registrySwitch(v); got != want {
			t.Errorf("registrySwitch(%d) = %q, want %q", v, got, want)
		}
	}
}

func TestMDEOnboarding(t *testing.T) {
	cases := []struct {
		name            string
		sense           bool
		value           int
		readable, onbrd bool
		state           *int
	}{
		{"onboarded", true, 1, true, true, shared.Int(1)},
		{"Sense present, not onboarded", true, 0, true, false, shared.Int(0)},
		{"no Sense service", false, 0, true, false, nil},
		{"unreadable", true, 0, false, false, nil},
	}
	for _, c := range cases {
		if on, state := mdeOnboarding(c.sense, c.value, c.readable); on != c.onbrd || !reflect.DeepEqual(state, c.state) {
			t.Errorf("%s: got %v, %v", c.name, on, state)
		}
	}
}

const w32tmOutput = "Leap Indicator: 0(no warning)\r\nStratum: 4 (secondary reference - syncd by (S)NTP)\r\nPrecision: -23 (119.209ns per tick)\r\n" +
	"Root Delay: 0.0361481s\r\nRoot Dispersion: 7.7914420s\r\nReferenceId: 0x14650E8A (source IP:  20.101.14.138)\r\n" +
	"Last Successful Sync Time: %TIME%\r\nSource: time.windows.com,0x9 \r\nPoll Interval: 10 (1024s)\r\n"

func TestParseW32tmStatus(t *testing.T) {
	dhaka := time.FixedZone("+06", 6*3600)
	now := time.Date(2026, 12, 31, 14, 0, 0, 0, dhaka)
	at := func(y int, m time.Month, d, h, mi, s int) time.Time { return time.Date(y, m, d, h, mi, s, 0, dhaka) }
	cases := []struct {
		name, value, pattern string
		want                 w32tmStatus
	}{
		{"en-US", "12/10/2026 1:02:03 PM", "M/d/yyyy", w32tmStatus{true, at(2026, 12, 10, 13, 2, 3)}},
		{"en-GB", "10/12/2026 13:02:03", "dd/MM/yyyy", w32tmStatus{true, at(2026, 12, 10, 13, 2, 3)}},
		{"ISO order", "2026-12-10 00:02:03", "yyyy-MM-dd", w32tmStatus{true, at(2026, 12, 10, 0, 2, 3)}},
		{"midnight, narrow space", "12/10/2026 12:02:03\u202fAM", "M/d/yyyy", w32tmStatus{true, at(2026, 12, 10, 0, 2, 3)}},
		{"never synchronised", "unspecified", "M/d/yyyy", w32tmStatus{read: true}},
		{"date order unknown", "12/10/2026 1:02:03 PM", "", w32tmStatus{}},
		{"wrong order", "31/12/2026 1:02:03 PM", "M/d/yyyy", w32tmStatus{}},
		{"in the future", "12/10/2027 1:02:03 PM", "M/d/yyyy", w32tmStatus{}},
		{"month name", "10-Dec-26 1:02:03 PM", "d-MMM-yy", w32tmStatus{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseW32tmStatus(strings.Replace(w32tmOutput, "%TIME%", c.value, 1), c.pattern, now)
			if got.read != c.want.read || !got.lastSuccess.Equal(c.want.lastSuccess) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
	if got := parseW32tmStatus("The following error occurred: The service has not been started. (0x80070426)\r\n", "M/d/yyyy", now); got.read {
		t.Errorf("error output read as %+v", got)
	}
}
