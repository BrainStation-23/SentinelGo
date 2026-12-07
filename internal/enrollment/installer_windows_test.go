package enrollment

import (
	"os/exec"
	"strings"
	"testing"
)

// authenticodeStatus is Get-AuthenticodeSignature's Status and
// StatusMessage for path, as "Status: message". The
// test is skipped only when Windows PowerShell isn't there; a check that
// runs and fails is a failure.
func authenticodeStatus(t *testing.T, path string) string {
	t.Helper()
	ps, err := exec.LookPath("powershell")
	if err != nil {
		t.Skipf("Windows PowerShell unavailable: %v", err)
	}
	script := "$s = Get-AuthenticodeSignature -LiteralPath '" + strings.ReplaceAll(path, "'", "''") + "'; $s.Status.ToString() + ': ' + $s.StatusMessage"
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput() // #nosec G204 -- test-only; the path is a t.TempDir() file
	if err != nil {
		t.Fatalf("Get-AuthenticodeSignature %s: %v: %s", path, err, out)
	}
	return strings.TrimSpace(string(out))
}

// A tag isn't covered by the signature: Windows verifies the tagged MSI
// exactly as the untagged one, with the same status and message. The
// fixture's test certificate doesn't chain to a trusted root, which Windows
// reports as UnknownError ("A certificate chain could not be built to a
// trusted root authority") once the file's hash matched; a hash that
// doesn't match is HashMismatch, and a file it can't read isn't signed.
func TestTaggedMSIStillVerifies(t *testing.T) {
	dir := t.TempDir()
	plain := taggedMSI(t, dir, "plain.msi", "")
	tagged := taggedMSI(t, dir, "tagged.msi", `{"v":1,"console":"https://console.example.com","code":"c"}`)
	before, after := authenticodeStatus(t, plain), authenticodeStatus(t, tagged)
	for _, bad := range []string{"NotSigned", "HashMismatch", "NotSupportedFileFormat", "Incompatible"} {
		if strings.HasPrefix(before, bad+":") {
			t.Fatalf("the untagged MSI didn't verify: %s", before)
		}
	}
	if after != before {
		t.Errorf("signature status: untagged %s, tagged %s", before, after)
	}
}
