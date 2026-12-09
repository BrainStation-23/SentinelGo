//go:build windows

package procinfo

import "github.com/shirou/gopsutil/v4/process"

// ownerAllowed is always true on Windows. The executable check is what makes
// a process the agent there: the install folder under Program Files is
// writable only by SYSTEM and Administrators (install.bat's icacls, the MSI,
// winsec.SecurePath), and QueryFullProcessImageNameW can't be spoofed. Reading
// the owner of a SYSTEM process needs its token, which an elevated prompt
// can't always open, so requiring it would hide the real service from -stop
// and -status.
func ownerAllowed(*process.Process) bool { return true }
