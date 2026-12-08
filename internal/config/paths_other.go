//go:build !windows

package config

// LegacyWindowsDir is the Windows data folder before #636.
var LegacyWindowsDir = `C:\SentinelGo\.sentinelgo`

// resolveLegacy: the Linux and macOS data folder, under /opt/sentinelgo,
// only root can create, and it hasn't moved.
func resolveLegacy(*Config) string { return "" }
