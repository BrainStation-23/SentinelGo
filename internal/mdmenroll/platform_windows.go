package mdmenroll

import (
	"context"
	"fmt"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modMDMRegistration = windows.NewLazySystemDLL("MDMRegistration.dll")
	procRegister       = modMDMRegistration.NewProc("RegisterDeviceWithManagement")
	procUnregister     = modMDMRegistration.NewProc("UnregisterDeviceWithManagement")
)

// noConsoleSession is what WTSGetActiveConsoleSessionId returns when no
// session is attached to the console.
const noConsoleSession = 0xFFFFFFFF

// ConsoleSession returns the session attached to the PC's console.
func ConsoleSession() (Session, bool) {
	id := windows.WTSGetActiveConsoleSessionId()
	if id == noConsoleSession || id == 0 {
		return Session{}, false
	}
	s := strconv.FormatUint(uint64(id), 10)
	return Session{ID: s, User: "the user of session " + s}, true
}

var (
	modWtsapi32                     = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = modWtsapi32.NewProc("WTSQuerySessionInformationW")
)

const (
	wtsSessionInfoEx      = 25 // WTS_INFO_CLASS WTSSessionInfoEx
	wtsSessionStateLock   = 0  // WTS_SESSIONSTATE_LOCK
	wtsSessionStateUnlock = 1  // WTS_SESSIONSTATE_UNLOCK
)

// wtsInfoExHead is the start of WTSINFOEXW at level 1. The union holding
// WTSINFOEX_LEVEL1_W has LARGE_INTEGER members, so it is 8-byte aligned and
// starts at offset 8; SessionFlags is its third field.
type wtsInfoExHead struct {
	Level        uint32
	_            uint32
	SessionID    uint32
	SessionState uint32
	SessionFlags int32
}

// ConsoleLocked reports whether the screen of the session with id
// sessionID is locked (WTSSessionInfoEx's SessionFlags). known is false
// when Windows doesn't say. The flags are inverted only on Windows 7 and
// Server 2008 R2, which Go no longer runs on.
func ConsoleLocked(sessionID string) (locked, known bool) {
	id, err := strconv.ParseUint(sessionID, 10, 32)
	if err != nil {
		return false, false
	}
	var buf *byte
	var size uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0, uintptr(id), wtsSessionInfoEx,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size))) // #nosec G103 -- out-parameters
	if r == 0 || buf == nil {
		return false, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf))) // #nosec G103 -- memory owned by wtsapi32
	if uintptr(size) < unsafe.Sizeof(wtsInfoExHead{}) {
		return false, false
	}
	h := *(*wtsInfoExHead)(unsafe.Pointer(buf)) // #nosec G103 -- WTSINFOEXW returned by the API
	return sessionFlagsLocked(h.Level, h.SessionFlags)
}

// sessionFlagsLocked reads WTSINFOEX_LEVEL1_W's SessionFlags.
func sessionFlagsLocked(level uint32, flags int32) (locked, known bool) {
	if level != 1 {
		return false, false
	}
	switch flags {
	case wtsSessionStateLock:
		return true, true
	case wtsSessionStateUnlock:
		return false, true
	}
	return false, false // WTS_SESSIONSTATE_UNKNOWN
}

// RenewADE: Automated Device Enrollment is Apple's.
var RenewADE func(ctx context.Context) error

// OpenProfileForUser is nil: Windows has no configuration profiles to present.
var OpenProfileForUser func(name string, data []byte, title, message string) error

// OfferEnrollForUser is nil: the Enroll now offer is the Mac's.
var OfferEnrollForUser func(ctx context.Context, title, message string) (bool, error)

// UserActive is nil: only a Mac waits for its user before presenting.
var UserActive func(s Session) bool

// OpenURLForUser runs in the session helper, as the user: ShellExecute hands
// the ms-device-enrollment: link to Settings.
var OpenURLForUser = func(u string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(u)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}

// RegisterWindows enrolls the device in MDM silently with
// RegisterDeviceWithManagement. It needs an elevated caller: the service
// (SYSTEM). The token is passed to Windows only, never logged.
func RegisterWindows(upn, discoveryURL, accessToken string) error {
	if err := procRegister.Find(); err != nil {
		return fmt.Errorf("MDM registration isn't available on this Windows: %w", err)
	}
	args := make([]uintptr, 3)
	for i, s := range []string{upn, discoveryURL, accessToken} {
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			return err
		}
		args[i] = uintptr(unsafe.Pointer(p)) // #nosec G103 -- Win32 string argument
	}
	hr, _, _ := procRegister.Call(args...)
	return hresult("RegisterDeviceWithManagement", hr)
}

// UnregisterWindows removes one MDM enrollment (by its GUID) with
// UnregisterDeviceWithManagement.
func UnregisterWindows(enrollmentID string) error {
	if !validEnrollmentID(enrollmentID) {
		return fmt.Errorf("unexpected enrollment ID %q", enrollmentID)
	}
	if err := procUnregister.Find(); err != nil {
		return fmt.Errorf("MDM registration isn't available on this Windows: %w", err)
	}
	id, err := windows.UTF16PtrFromString(enrollmentID)
	if err != nil {
		return err
	}
	hr, _, _ := procUnregister.Call(uintptr(unsafe.Pointer(id))) // #nosec G103 -- Win32 string argument
	return hresult("UnregisterDeviceWithManagement", hr)
}

// hresult turns a failed HRESULT into an error with Windows' message.
func hresult(fn string, hr uintptr) error {
	if hr == 0 {
		return nil
	}
	return fmt.Errorf("%s: 0x%08X (%v)", fn, uint32(hr), syscall.Errno(hr)) // #nosec G115 -- an HRESULT is 32 bits; the upper half of the register is unused
}
