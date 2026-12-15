package security

import (
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// deviceGuardScript reads what Device Guard is running, not how it is
// configured: Win32_DeviceGuard reports VBS and its services as the
// hypervisor started them, whichever switch, policy or default turned them
// on (#656).
const deviceGuardScript = `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop | ` +
	`Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning | ConvertTo-Json -Compress`

// Win32_DeviceGuard values.
const (
	vbsStatusRunning             = 2 // VirtualizationBasedSecurityStatus: 0 off, 1 configured not running, 2 running
	securityServiceCredGuard     = 1 // SecurityServicesRunning: Credential Guard
	securityServiceHVCI          = 2 // SecurityServicesRunning: memory integrity (HVCI)
	deviceGuardServicesPropName  = "SecurityServicesRunning"
	deviceGuardVBSStatusPropName = "VirtualizationBasedSecurityStatus"
)

// parseDeviceGuardJSON maps the deviceGuardScript output to the running
// state of VBS, Credential Guard and memory integrity. ok is false when the
// output isn't a Win32_DeviceGuard object with a VBS status, so the caller
// falls back to the registry. SecurityServicesRunning may be an array, a
// bare number (ConvertTo-Json unwraps one element on some PowerShell
// versions) or null.
func parseDeviceGuardJSON(output string) (shared.CoreIsolationInfo, bool) {
	rows := decodePSObjects(output)
	if len(rows) == 0 {
		return shared.CoreIsolationInfo{}, false
	}
	row := rows[0]
	status, ok := row[deviceGuardVBSStatusPropName].(float64)
	if !ok {
		return shared.CoreIsolationInfo{}, false
	}
	running := map[int]bool{}
	switch v := row[deviceGuardServicesPropName].(type) {
	case float64:
		running[int(v)] = true
	case []any:
		for _, e := range v {
			if n, ok := e.(float64); ok {
				running[int(n)] = true
			}
		}
	}
	return shared.CoreIsolationInfo{
		VBSEnabled:             int(status) == vbsStatusRunning,
		CredentialGuardEnabled: running[securityServiceCredGuard],
		MemoryIntegrityEnabled: running[securityServiceHVCI],
	}, true
}

// readDeviceGuard runs deviceGuardScript; ok is false when the query fails
// (old Windows build, class missing, PowerShell unavailable).
func readDeviceGuard() (shared.CoreIsolationInfo, bool) {
	out, err := shared.RunPowerShell(deviceGuardScript)
	if err != nil || strings.TrimSpace(out) == "" {
		return shared.CoreIsolationInfo{}, false
	}
	return parseDeviceGuardJSON(out)
}
