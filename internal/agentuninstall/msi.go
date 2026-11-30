package agentuninstall

import (
	"fmt"
	"regexp"
	"strings"
)

// UpgradeCodes identify the agent's MSIs across versions.
var UpgradeCodes = []string{
	GenericMSIUpgradeCode,
	"{C44C40C2-EA38-4EB0-AF7C-9B98F556B4AD}", // the backend's per-agent MSI (Compliance-OS src/lib/installer-packages/msi.ts)
}

// GenericMSIUpgradeCode is the generic and read-only MSIs' (scripts/msi
// uses this constant).
const GenericMSIUpgradeCode = "{80615706-0C1E-43A0-8101-8F2B18A05C7B}"

var productCodeRE = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// PackGUID converts a GUID to the "packed" form Windows Installer uses as
// registry key names (HKLM\SOFTWARE\Classes\Installer\UpgradeCodes\<packed>):
// the first three groups reversed, then each byte of the rest with its two
// hex digits swapped. The transform is its own inverse, so UnpackGUID uses
// it the other way.
func PackGUID(guid string) (string, error) {
	if !productCodeRE.MatchString(guid) {
		return "", fmt.Errorf("not a GUID: %q", guid)
	}
	h := strings.ToUpper(strings.ReplaceAll(strings.Trim(guid, "{}"), "-", ""))
	return packHex(h), nil
}

// UnpackGUID is the inverse of PackGUID.
func UnpackGUID(packed string) (string, error) {
	if len(packed) != 32 || !isHex(packed) {
		return "", fmt.Errorf("not a packed GUID: %q", packed)
	}
	h := packHex(strings.ToUpper(packed))
	return "{" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32] + "}", nil
}

func packHex(h string) string {
	var b strings.Builder
	b.WriteString(reverse(h[0:8]))
	b.WriteString(reverse(h[8:12]))
	b.WriteString(reverse(h[12:16]))
	for i := 16; i < 32; i += 2 {
		b.WriteByte(h[i+1])
		b.WriteByte(h[i])
	}
	return b.String()
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
