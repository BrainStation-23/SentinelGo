package services

import (
	"strings"
	"testing"
)

const launchctlOut = "PID\tStatus\tLabel\n77\t0\tcom.example.agent\n"

func TestPlatformServices_ExecutablePath(t *testing.T) {
	orig := launchdPlistGlobs
	t.Cleanup(func() { launchdPlistGlobs = orig })
	launchdPlistGlobs = []string{"/System/Library/LaunchDaemons/com.apple.syslogd.plist"}
	for _, plutilOK := range []bool{true, false} {
		stubCollectCmd(t, func(cmd string) (string, error) {
			switch {
			case cmd == "launchctl list":
				return launchctlOut, nil
			case plutilOK && strings.HasPrefix(cmd, "plutil "):
				return launchdPlist("com.example.agent", "<key>Program</key><string>/opt/agent</string>"), nil
			}
			return "", errCmd
		})
		want := map[bool]string{true: "/opt/agent", false: ""}[plutilOK]
		got := NewServicesService().GetServiceList()
		if len(got) != 1 || got[0].PID != 77 || got[0].ExecutablePath != want {
			t.Errorf("plutil ok %v: got %+v, want executable %q", plutilOK, got, want)
		}
	}
}
