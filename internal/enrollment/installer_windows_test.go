package enrollment

import (
	"os/exec"
	"strings"
	"testing"
)

// authenticodeStatus is Get-AuthenticodeSignature's Status for path.
func authenticodeStatus(t *testing.T, path string) string {
	t.Helper()
	script := "(Get-AuthenticodeSignature -LiteralPath '" + strings.ReplaceAll(path, "'", "''") + "').Status.ToString()"
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output() // #nosec G204 -- test-only; the path is a t.TempDir() file
	if err != nil {
		t.Skipf("Get-AuthenticodeSignature unavailable: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// A tag isn't covered by the signature: Windows verifies the tagged MSI
// exactly as the untagged one. The fixture's test certificate doesn't chain
// to a trusted root, so both report the same untrusted status, never
// HashMismatch.
func TestTaggedMSIStillVerifies(t *testing.T) {
	dir := t.TempDir()
	plain := taggedMSI(t, dir, "plain.msi", "")
	tagged := taggedMSI(t, dir, "tagged.msi", `{"v":1,"console":"https://console.example.com","code":"c"}`)
	before, after := authenticodeStatus(t, plain), authenticodeStatus(t, tagged)
	if after == "HashMismatch" || after == "NotSigned" || after != before {
		t.Errorf("signature status: untagged %s, tagged %s", before, after)
	}
}
