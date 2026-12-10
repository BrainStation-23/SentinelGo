//go:build !windows

package config

// LegacyWindowsDir is the Windows data folder before #636.
var LegacyWindowsDir = `C:\SentinelGo\.sentinelgo`

// mapLegacyPath and adoptLegacy: the Linux and macOS data folder, under
// /opt/sentinelgo, only root can create, and it hasn't moved.
func mapLegacyPath(*Config) bool { return false }

func adoptLegacy(*Config) string { return "" }
