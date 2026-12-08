package enrollment

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// TokenMayArriveLater: Intune or a GPO can set the policy key after the MSI
// installed the agent (#613), so with no token yet the agent waits for one.
const TokenMayArriveLater = true

// The policy registry key (#613): Windows' equivalent of macOS managed
// preferences. Intune (custom OMA-URI or ADMX ingestion) and GPO set it,
// with installer/admx/SentinelGo.admx; only administrators can write under
// SOFTWARE\Policies. Vars for tests.
var (
	policyRoot = registry.LOCAL_MACHINE
	policyPath = `SOFTWARE\Policies\SentinelGo`
)

// policyOrigin names the key in logs.
const policyOrigin = `the policy registry key HKLM\SOFTWARE\Policies\SentinelGo`

// platformSource reads the token from the policy registry key: values
// EnrollmentToken, and either ServerURL and AnonKey or ConsoleURL (whose
// discovery document supplies them). No key, or no token in it, is
// ErrNoToken.
func platformSource() (Source, error) {
	k, err := registry.OpenKey(policyRoot, policyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return Source{}, ErrNoToken
	}
	if err != nil {
		return Source{}, fmt.Errorf("reading %s: %w", policyOrigin, err)
	}
	defer func() { _ = k.Close() }()
	hardenPolicyKey()

	// The token first: without one the key is absent as far as enrollment
	// goes, so a stray value next to it can't block a fallback source.
	read := func(name string) (string, error) {
		s, _, err := k.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("reading %s value %s: %w", policyOrigin, name, err)
		}
		return s, nil
	}
	var v struct{ token, serverURL, anonKey, consoleURL string }
	if v.token, err = read("EnrollmentToken"); err != nil {
		return Source{}, err
	}
	if v.token == "" {
		return Source{}, ErrNoToken
	}
	for name, dst := range map[string]*string{
		"ServerURL":  &v.serverURL,
		"AnonKey":    &v.anonKey,
		"ConsoleURL": &v.consoleURL,
	} {
		if *dst, err = read(name); err != nil {
			return Source{}, err
		}
	}
	return validate(Source{Token: v.token, ServerURL: v.serverURL, AnonKey: v.anonKey, ConsoleURL: v.consoleURL,
		Via: ViaPolicy, Origin: policyOrigin})
}

// policyKeySDDL lets only SYSTEM and administrators open the policy key.
// Group Policy and the MDM client write it as SYSTEM.
const policyKeySDDL = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)"

// hardenPolicyKey takes the policy key away from standard users (#623
// review): by default every user can read SOFTWARE\Policies, and the key's
// token, often one a console accepts from many devices, would let any of
// them enroll devices of their own into the organization. Only the
// service (SYSTEM) does it; it is best effort, and a policy refresh that
// recreates the key undoes it until the agent next reads the key, so the
// docs ask for a short-lived token limited to the devices targeted.
func hardenPolicyKey() {
	if !runningAsSystem() {
		return
	}
	k, err := registry.OpenKey(policyRoot, policyPath, windows.WRITE_DAC|windows.READ_CONTROL|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer func() { _ = k.Close() }()
	sd, err := windows.SecurityDescriptorFromString(policyKeySDDL)
	if err != nil {
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return
	}
	_ = windows.SetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// runningAsSystem reports whether the process runs as LocalSystem (the
// service).
func runningAsSystem() bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	return user.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}
