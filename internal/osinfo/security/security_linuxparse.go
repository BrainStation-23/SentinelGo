package security

// Parsers for the Linux security collectors. No OS suffix so they are
// tested everywhere; security_linux.go reads the raw values.

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// unitState is a systemd unit's state from `systemctl show`.
type unitState struct {
	installed bool // the unit exists; "is-active" can't tell (#718)
	active    bool
	enabled   bool // starts at boot
}

// parseUnitShow parses `systemctl show <unit> -p LoadState -p ActiveState
// -p UnitFileState`. ok is false when the output has no LoadState.
func parseUnitShow(out string) (s unitState, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		key, val, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch key {
		case "LoadState":
			ok = val != ""
			s.installed = ok && val != "not-found"
		case "ActiveState":
			s.active = val == "active"
		case "UnitFileState":
			s.enabled = val == "enabled" || val == "enabled-runtime"
		}
	}
	if !s.installed {
		s = unitState{}
	}
	return s, ok
}

// blockNode is one device of `lsblk --json -o NAME,TYPE,FSTYPE,MOUNTPOINTS`.
// Before util-linux 2.37 there is only MOUNTPOINT, one per device.
type blockNode struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	FSType      string      `json:"fstype"`
	MountPoint  string      `json:"mountpoint"`
	MountPoints []string    `json:"mountpoints"` // null entries decode as ""
	Children    []blockNode `json:"children"`
}

const luksFSType = "crypto_LUKS"

// linuxDiskEncryption works out the encryption state from lsblk (#729):
// "Encrypted" only when the root file system, and /home when it is a separate
// one, are on LUKS; "Partially Encrypted" when some device is but those
// aren't. ok is false when the output can't be parsed or shows neither a LUKS
// device nor where the root file system is (a ZFS root, a container).
func linuxDiskEncryption(out string) (enc shared.DeviceEncryptionInfo, ok bool) {
	var tree struct {
		BlockDevices []blockNode `json:"blockdevices"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &tree) != nil || len(tree.BlockDevices) == 0 {
		return enc, false
	}
	var (
		devices []string
		// mounted holds whether each mount point is on LUKS. A device with
		// several parents (RAID, LVM) is listed under each; all must be.
		mounted = map[string]bool{}
		walk    func(nodes []blockNode, onLUKS bool)
	)
	walk = func(nodes []blockNode, onLUKS bool) {
		for _, n := range nodes {
			luks := onLUKS || n.FSType == luksFSType
			if n.FSType == luksFSType && !slices.Contains(devices, n.Name) {
				devices = append(devices, n.Name)
			}
			for _, m := range append(n.MountPoints, n.MountPoint) {
				if m != "" {
					was, seen := mounted[m]
					mounted[m] = luks && (was || !seen)
				}
			}
			walk(n.Children, luks)
		}
	}
	walk(tree.BlockDevices, false)

	rootLUKS, rootSeen := mounted["/"]
	homeLUKS, homeSeen := mounted["/home"]
	switch {
	case rootLUKS && (homeLUKS || !homeSeen):
		enc.EncryptionProvider, enc.EncryptionStatus, enc.ProtectionStatus = "LUKS", "Encrypted", "Enabled"
	case len(devices) > 0:
		// The system or home volume can be read without a key, so the disk
		// as a whole isn't protected.
		enc.EncryptionProvider, enc.EncryptionStatus, enc.ProtectionStatus = "LUKS", "Partially Encrypted", "Disabled"
	case rootSeen:
		enc.EncryptionProvider, enc.EncryptionStatus, enc.ProtectionStatus = "None", "Unencrypted", "Disabled"
	default:
		return enc, false
	}
	enc.EncryptedDevices = devices
	return enc, true
}

// tpmMajorVersion turns tpm_version_major into the version reported.
func tpmMajorVersion(major string) string {
	switch strings.TrimSpace(major) {
	case "1":
		return "1.2"
	case "2":
		return "2.0"
	}
	return stateUnknown
}

// modprobeBlocksUSBStorage reports whether a modprobe.d file keeps the USB
// storage module from loading: a blacklist line, or an install line that runs
// true or false instead of loading it. modprobe treats "-" and "_" in module
// names alike (#725).
func modprobeBlocksUSBStorage(conf string) bool {
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(strings.ToLower(line))
		if len(f) < 2 || strings.ReplaceAll(f[1], "-", "_") != "usb_storage" {
			continue
		}
		switch f[0] {
		case "blacklist":
			return true
		case "install":
			if len(f) > 2 && slices.Contains([]string{"/bin", "/usr/bin"}, path.Dir(f[2])) &&
				(path.Base(f[2]) == "true" || path.Base(f[2]) == "false") {
				return true
			}
		}
	}
	return false
}
