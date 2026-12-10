//go:build windows

package winsec

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trustedInstaller is NT SERVICE\TrustedInstaller, which owns system files.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// writeAccess is any right that changes a file's contents, its DACL or its
// owner.
const writeAccess = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.MAXIMUM_ALLOWED

// CreateAdminOnly creates path, which must not exist, for writing, with
// the security CheckAdminOnly accepts already in place when the file
// comes into being: a protected DACL granting full access to SYSTEM and
// the Administrators group and, when the process is elevated, the
// Administrators group as owner. No one else is let open it while the
// returned file is open.
//
// A file made first and secured afterwards (os.WriteFile, then a DACL)
// is not the same: a handle opened before the DACL changed keeps its
// access, and a file already at path is reused, so a standard user who
// left one there, open, can rewrite whatever is saved through it (#623
// review). CREATE_NEW refuses an existing file, and a file created with
// its security has no moment in which anyone else may open it.
//
// Unlike SecurePath it doesn't grant the running account access when that
// account is elevated (an administrator, or SYSTEM): another administrator
// writing the file must not leave an ACE the service then refuses. An
// unelevated account (a test) keeps access, since it couldn't read the
// file back otherwise.
func CreateAdminOnly(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	elevated := windows.GetCurrentProcessToken().IsElevated()
	dacl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	if !elevated {
		sid, err := currentUserSID()
		if err != nil {
			return nil, fmt.Errorf("reading the running account: %w", err)
		}
		dacl += fmt.Sprintf("(A;;FA;;;%s)", sid)
	}
	create := func(sddl string) (windows.Handle, error) {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return windows.InvalidHandle, fmt.Errorf("parse SDDL: %w", err)
		}
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa)) // #nosec G103 -- the struct's own size, as CreateFile requires
		return windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, sa,
			windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	}
	var h windows.Handle
	if elevated {
		// The owner of a file an elevated administrator creates is usually
		// the Administrators group already; with the "object creator"
		// policy it is the account, which CheckAdminOnly refuses, so it is
		// asked for. A token that can't name the group owner gets the
		// default one: SYSTEM's, or the account's.
		h, err = create("O:BA" + dacl)
		if errors.Is(err, windows.ERROR_INVALID_OWNER) {
			h, err = create(dacl)
		}
	} else {
		h, err = create(dacl)
	}
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// CheckAdminOnly returns an error unless the open file f is owned by
// SYSTEM, the Administrators group, TrustedInstaller, the running account
// or an administrator's account, and its DACL lets no one else write it. A standard user can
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
		return fmt.Errorf("it is owned by %s, not SYSTEM or an administrator", owner)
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

// CheckAdminOnlyDir returns an error unless path is a plain folder (not a
// link or junction) that CheckAdminOnly accepts. The folder itself is
// opened, never what a reparse point there leads to, and checked through
// that handle. A folder a standard user made, at the root of C: say, is
// theirs, and so is anything put in it, even by an administrator: they
// can change its access list or swap its files (#623 review).
func CheckAdminOnlyDir(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("reading its attributes: %w", err)
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return errors.New("it is a link or junction")
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		return errors.New("it isn't a folder")
	}
	return CheckAdminOnly(h)
}

// trustedSIDs returns a test for the accounts that may own or write an
// admin-only file: SYSTEM, the Administrators group, TrustedInstaller, the
// running account, and any account in the Administrators group. The last
// matters where Windows makes the account, not the group, the owner of
// what an administrator creates: the built-in Administrator account and
// servers without UAC, where install.bat (or an administrator by hand)
// copies config.json into place. A standard user is in none of these.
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
	members := map[string]bool{}
	return func(sid *windows.SID) bool {
		for _, t := range list {
			if sid.Equals(t) {
				return true
			}
		}
		key := sid.String()
		member, seen := members[key]
		if !seen {
			member = IsAdministrator(sid)
			members[key] = member
		}
		return member
	}, nil
}

var procNetUserGetLocalGroups = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserGetLocalGroups")

// lgIncludeIndirect asks NetUserGetLocalGroups for the local groups a user
// is in through a domain group too (Domain Admins in Administrators).
const lgIncludeIndirect = 1

// maxPreferredLength is MAX_PREFERRED_LENGTH: the API sizes the buffer.
const maxPreferredLength = uintptr(0xFFFFFFFF)

// localGroupUsersInfo0 is LOCALGROUP_USERS_INFO_0.
type localGroupUsersInfo0 struct {
	name *uint16
}

// IsAdministrator reports whether sid is a user account in this computer's
// Administrators group, directly or through a group. A domain account's
// groups come from its domain controller: when it can't be reached, the
// answer is false.
func IsAdministrator(sid *windows.SID) bool {
	account, domain, use, err := sid.LookupAccount("")
	if err != nil || use != windows.SidTypeUser {
		return false
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	// Group names are localised (Administratoren, Administrateurs): the
	// group's own name on this computer is the one listed.
	adminsName, _, _, err := admins.LookupAccount("")
	if err != nil {
		return false
	}
	user, err := windows.UTF16PtrFromString(domain + `\` + account)
	if err != nil {
		return false
	}
	var buf *byte
	var read, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(user)), 0, lgIncludeIndirect, // #nosec G103 -- arguments of a Windows API call
		uintptr(unsafe.Pointer(&buf)), maxPreferredLength, // #nosec G103 -- the API allocates the buffer
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total))) // #nosec G103 -- counts the API fills in
	if buf != nil {
		defer func() { _ = windows.NetApiBufferFree(buf) }()
	}
	if r != 0 || buf == nil {
		return false
	}
	for _, g := range unsafe.Slice((*localGroupUsersInfo0)(unsafe.Pointer(buf)), read) { // #nosec G103 -- read entries of LOCALGROUP_USERS_INFO_0, as the API returned them
		if strings.EqualFold(windows.UTF16PtrToString(g.name), adminsName) {
			return true
		}
	}
	return false
}
