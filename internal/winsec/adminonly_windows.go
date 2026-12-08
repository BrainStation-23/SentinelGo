//go:build windows

package winsec

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trustedInstaller is NT SERVICE\TrustedInstaller, which owns system files.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// writeAccess is any right that changes a file's contents, its DACL or its
// owner.
const writeAccess = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED

// SecureAdminOnly gives path a protected DACL granting full access to
// SYSTEM and the Administrators group, and, when the process can, makes
// the Administrators group its owner, so that CheckAdminOnly accepts it.
// Unlike SecurePath it doesn't grant the running account access when that
// account is elevated (an administrator, or SYSTEM): another administrator
// writing the file must not leave an ACE the service then refuses. An
// unelevated account (a test) keeps access, since it couldn't read the
// file back otherwise.
func SecureAdminOnly(path string) error {
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	tok := windows.GetCurrentProcessToken()
	elevated := tok.IsElevated()
	if !elevated {
		if sid, err := currentUserSID(); err == nil && sid != "" {
			sddl += fmt.Sprintf("(A;;FA;;;%s)", sid)
		}
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if elevated {
		// The owner of a file an elevated administrator creates is usually
		// the Administrators group already; with the "object creator"
		// policy it is the account, which CheckAdminOnly refuses.
		if admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
			if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info|windows.OWNER_SECURITY_INFORMATION,
				admins, nil, dacl, nil); err == nil {
				return nil
			}
		}
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
}

// CheckAdminOnly returns an error unless the open file f is owned by
// SYSTEM, the Administrators group, TrustedInstaller or the running
// account, and its DACL lets no one else write it. A standard user can
// create a file where an installer later puts its own (a folder made
// under C:\ before the install, say); such a file is theirs, so its owner
// gives it away. The file is checked through its handle, so the file read
// afterwards is the one checked.
func CheckAdminOnly(f windows.Handle) error {
	sd, err := windows.GetSecurityInfo(f, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading its security: %w", err)
	}
	trusted, err := trustedSIDs()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("it has no owner")
	}
	if !trusted(owner) {
		return fmt.Errorf("it is owned by %s, not SYSTEM or Administrators", owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("it has no access list, so anyone can write it")
	}
	for i := uint32(0); ; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			break // past the last ACE
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue // doesn't apply to the file itself, or takes access away
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("its access list has an entry of type %d this check doesn't read", ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header, as GetAce lays it out
		if ace.Mask&writeAccess != 0 && !trusted(sid) {
			return fmt.Errorf("%s can write it", sid)
		}
	}
	return nil
}

// trustedSIDs returns a test for the accounts that may own or write an
// admin-only file.
func trustedSIDs() (func(*windows.SID) bool, error) {
	var list []*windows.SID
	for _, t := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		sid, err := windows.CreateWellKnownSid(t)
		if err != nil {
			return nil, err
		}
		list = append(list, sid)
	}
	if ti, err := windows.StringToSid(trustedInstaller); err == nil {
		list = append(list, ti)
	}
	// The running account: SYSTEM for the service, the developer in tests.
	if user, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		list = append(list, user.User.Sid)
	}
	return func(sid *windows.SID) bool {
		for _, t := range list {
			if sid.Equals(t) {
				return true
			}
		}
		return false
	}, nil
}
