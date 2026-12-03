//go:build !linux

package internal

import "sentinelgo/internal/mdmenroll"

// consoleSession is the session at the console: the active console session
// on Windows, the owner of /dev/console on macOS. A var so tests can set it.
var consoleSession = mdmenroll.ConsoleSession

// consoleLocked reports whether that session's screen is locked.
var consoleLocked = mdmenroll.ConsoleLocked
