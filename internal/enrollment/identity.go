package enrollment

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"runtime"
	"strings"
)

// Linux identity sources (#627). Vars for tests.
var (
	machineIDPath   = "/etc/machine-id"
	productUUIDPath = "/sys/class/dmi/id/product_uuid" // root-only; the agent is root
)

// machineAppID is this application's ID for machine-ID derivation: the
// same derivation as systemd's sd_id128_get_machine_app_specific, so an
// administrator can reproduce the value an agent sent with
//
//	systemd-id128 machine-id --app-specific=7839686e92a6406694c7f67423bc2530
//
// Never change it: the backend matches devices on the value it yields.
var machineAppID = [16]byte{0x78, 0x39, 0x68, 0x6e, 0x92, 0xa6, 0x40, 0x66, 0x94, 0xc7, 0xf6, 0x74, 0x23, 0xbc, 0x25, 0x30}

// HostIdentity adds what the OS itself knows about the device to id. On
// Linux (#627) that is the SMBIOS UUID, when id has none, and the machine
// ID; other platforms get theirs from the MDM collector, so id is returned
// unchanged there.
func HostIdentity(id Identity) Identity {
	if runtime.GOOS != "linux" {
		return id
	}
	return linuxIdentity(id)
}

func linuxIdentity(id Identity) Identity {
	if id.SMBIOSUUID == "" {
		id.SMBIOSUUID = smbiosUUID(readTrimmed(productUUIDPath))
	}
	id.MachineID = appSpecificMachineID(readTrimmed(machineIDPath))
	return id
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed system paths (vars only for tests)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// smbiosUUID is raw as a lower-case UUID, or "" when it isn't one or is a
// placeholder a firmware ships unset (all zeros, all ones).
func smbiosUUID(raw string) string {
	u := strings.ToLower(raw)
	if !uuidPattern.MatchString(u) {
		return ""
	}
	switch strings.ReplaceAll(u, "-", "") {
	case strings.Repeat("0", 32), strings.Repeat("f", 32):
		return ""
	}
	return u
}

// appSpecificMachineID derives this application's ID from a machine ID (32
// hex digits): HMAC-SHA256 keyed with the machine ID over machineAppID, cut
// to 16 bytes and marked as a version 4 UUID, written as 32 lower-case hex
// digits. systemd recommends this over sending the machine ID, which other
// software uses as a key. "" for a missing, uninitialized or malformed ID:
// an image built for cloning has an empty /etc/machine-id until first boot.
func appSpecificMachineID(raw string) string {
	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != 16 || raw != strings.ToLower(raw) || allZero(key) {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write(machineAppID[:])
	sum := m.Sum(nil)[:16]
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return hex.EncodeToString(sum)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
