package security

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	// helloPolicyKey is the Windows Hello for Business policy (GPO or MDM).
	helloPolicyKey = `SOFTWARE\Policies\Microsoft\PassportForWork`
	// helloPINProviderKey is the PIN credential provider. Windows keeps one
	// subkey per user SID; LogonCredsAvailable = 1 means that user has a
	// Windows Hello credential (PIN, which face and fingerprint also need).
	helloPINProviderKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{D6886603-9D2F-4EB2-B667-1971041FA96B}`
)

// collectWindowsHello reports Windows Hello as Enabled when the Hello for
// Business policy turns it on or a local user has set up a Hello credential
// (#655).
func collectWindowsHello() string {
	found, readable := helloCredentialPresent()
	return windowsHelloStatus(
		regInt(registry.LOCAL_MACHINE, helloPolicyKey, "Enabled"),
		regInt(registry.LOCAL_MACHINE, helloPolicyKey, "PassportForWork"),
		found, readable)
}

// helloCredentialPresent reports whether any user SID under the PIN
// credential provider has LogonCredsAvailable = 1. readable is false when
// the provider key can't be opened or listed.
func helloCredentialPresent() (found, readable bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, helloPINProviderKey, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		return false, false
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return false, false
	}
	for _, sid := range names {
		if !isUserSID(sid) {
			continue
		}
		if regInt(registry.LOCAL_MACHINE, helloPINProviderKey+`\`+sid, "LogonCredsAvailable") == 1 {
			return true, true
		}
	}
	return false, true
}

// isUserSID matches local and domain (S-1-5-21-) and Entra ID (S-1-12-1-)
// accounts.
func isUserSID(s string) bool {
	return strings.HasPrefix(s, "S-1-5-21-") || strings.HasPrefix(s, "S-1-12-1-")
}

// windowsHelloStatus combines the Hello for Business policy values (-1 when
// absent) with the local credential check:
//   - policy Enabled or PassportForWork = 1 → Enabled;
//   - policy Enabled = 0 turns Hello off, so → Disabled even with a
//     credential;
//   - otherwise a user's Hello credential → Enabled, none → Disabled, and
//     an unreadable provider key → Unknown.
func windowsHelloStatus(policyEnabled, policyPassport int, credFound, credReadable bool) string {
	switch {
	case policyEnabled == 1 || policyPassport == 1:
		return "Enabled"
	case policyEnabled == 0:
		return "Disabled"
	case !credReadable:
		return "Unknown"
	case credFound:
		return "Enabled"
	default:
		return "Disabled"
	}
}
