//go:build windows

package cli

import "golang.org/x/sys/windows"

// processElevated is an elevated Administrator, or SYSTEM: the MSI runs
// `-consent-mode` as a deferred custom action under LocalSystem.
func processElevated() bool {
	t := windows.GetCurrentProcessToken()
	if t.IsElevated() {
		return true
	}
	u, err := t.GetTokenUser()
	return err == nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}
