//go:build windows

package cli

import "golang.org/x/sys/windows"

func processElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
