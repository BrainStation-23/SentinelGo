package enrollment

import (
	"errors"
	"fmt"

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
