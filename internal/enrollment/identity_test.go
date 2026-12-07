package enrollment

import (
	"os"
	"path/filepath"
	"testing"
)

// The derivation matches systemd's: the first vector is
// `systemd-id128 machine-id --app-specific=7839686e92a6406694c7f67423bc2530`
// on a host whose /etc/machine-id is 45db50b0..., the second openssl's HMAC
// with the UUID v4 bits set.
func TestAppSpecificMachineID(t *testing.T) {
	for raw, want := range map[string]string{
		"45db50b0077b4bb194e498ecf211c6ab": "8ffa7367a92b4b72bee34e8b3e075ab0",
		"0123456789abcdef0123456789abcdef": "c7cfb3c3e94f4ab5a0af222da83c6596",
		"":                                 "",
		"uninitialized":                    "",
		"00000000000000000000000000000000": "",
		"0123456789ABCDEF0123456789ABCDEF": "", // machine-id(5) is lower case
		"0123456789abcdef":                 "",
	} {
		if got := appSpecificMachineID(raw); got != want {
			t.Errorf("appSpecificMachineID(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestSMBIOSUUID(t *testing.T) {
	for raw, want := range map[string]string{
		"4C4C4544-0042-3510-8052-B4C04F4E3132": "4c4c4544-0042-3510-8052-b4c04f4e3132",
		"00000000-0000-0000-0000-000000000000": "",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF": "",
		"Not Settable":                         "",
		"":                                     "",
	} {
		if got := smbiosUUID(raw); got != want {
			t.Errorf("smbiosUUID(%q) = %q, want %q", raw, got, want)
		}
	}
}

// The Linux identity reads the machine ID and the DMI UUID; a UUID the MDM
// collector found already is kept.
func TestLinuxIdentity(t *testing.T) {
	dir := t.TempDir()
	prevMID, prevUUID := machineIDPath, productUUIDPath
	t.Cleanup(func() { machineIDPath, productUUIDPath = prevMID, prevUUID })
	machineIDPath, productUUIDPath = filepath.Join(dir, "machine-id"), filepath.Join(dir, "product_uuid")

	if id := linuxIdentity(Identity{Serial: "S"}); id != (Identity{Serial: "S"}) {
		t.Errorf("no files: %+v", id)
	}
	if err := os.WriteFile(machineIDPath, []byte("45db50b0077b4bb194e498ecf211c6ab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(productUUIDPath, []byte("4C4C4544-0042-3510-8052-B4C04F4E3132\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := Identity{Serial: "S", SMBIOSUUID: "4c4c4544-0042-3510-8052-b4c04f4e3132", MachineID: "8ffa7367a92b4b72bee34e8b3e075ab0"}
	if id := linuxIdentity(Identity{Serial: "S"}); id != want {
		t.Errorf("linuxIdentity = %+v, want %+v", id, want)
	}
	if id := linuxIdentity(Identity{SMBIOSUUID: "kept"}); id.SMBIOSUUID != "kept" {
		t.Errorf("SMBIOSUUID = %q, want the collector's", id.SMBIOSUUID)
	}
}
