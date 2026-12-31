package security

import (
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func TestParseUnitShow(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want unitState
		ok   bool
	}{
		{"active", "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n", unitState{true, true, true}, true},
		{"inactive", "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n", unitState{installed: true}, true},
		{"failed", "LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n", unitState{installed: true, enabled: true}, true},
		{"not found", "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n", unitState{}, true},
		{"no output", "", unitState{}, false},
	}
	for _, c := range cases {
		if got, ok := parseUnitShow(c.out); got != c.want || ok != c.ok {
			t.Errorf("%s: got %+v, %v; want %+v, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestLinuxDiskEncryption(t *testing.T) {
	const (
		luksRoot  = `{"name":"sda3","fstype":"crypto_LUKS","mountpoints":[null],"children":[{"name":"r","fstype":"btrfs","mountpoints":["/home","/"]}]}`
		plainRoot = `{"name":"sda2","fstype":"ext4","mountpoints":["/"]}`
		plainHome = `{"name":"sda4","fstype":"ext4","mountpoints":["/home"]}`
		luksHome  = `{"name":"sda5","fstype":"crypto_LUKS","children":[{"name":"h","fstype":"ext4","mountpoints":["/home"]}]}`
		luksIdle  = `{"name":"sdb1","fstype":"crypto_LUKS","mountpoints":[null]}`
		luksLVM   = `{"name":"sda3","fstype":"crypto_LUKS","children":[{"name":"pv","fstype":"LVM2_member","children":[{"name":"vg-root","fstype":"xfs","mountpoints":["/"]}]}]}`
	)
	enc := func(status, protection string, devices ...string) *shared.DeviceEncryptionInfo {
		provider := "LUKS"
		if len(devices) == 0 {
			provider = "None"
		}
		return &shared.DeviceEncryptionInfo{EncryptionStatus: status, ProtectionStatus: protection, EncryptionProvider: provider, EncryptedDevices: devices}
	}
	cases := []struct {
		name string
		devs string
		want *shared.DeviceEncryptionInfo // nil: couldn't tell
	}{
		{"root and home on LUKS", luksRoot, enc("Encrypted", "Enabled", "sda3")},
		{"LVM on LUKS", luksLVM, enc("Encrypted", "Enabled", "sda3")},
		{"home not on LUKS", luksLVM + "," + plainHome, enc("Partially Encrypted", "Disabled", "sda3")},
		{"only home on LUKS", plainRoot + "," + luksHome, enc("Partially Encrypted", "Disabled", "sda5")},
		{"unmounted LUKS disk", plainRoot + "," + luksIdle, enc("Partially Encrypted", "Disabled", "sdb1")},
		{"no LUKS", plainRoot + "," + plainHome, enc("Unencrypted", "Disabled")},
		{"RAID with one plain member", `{"name":"sda3","fstype":"crypto_LUKS","children":[{"name":"md0","mountpoints":["/"]}]},{"name":"sdb3","children":[{"name":"md0","mountpoints":["/"]}]}`,
			enc("Partially Encrypted", "Disabled", "sda3")},
		{"root not a block device (ZFS)", `{"name":"sda1","fstype":"zfs_member","mountpoints":[null]}`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := linuxDiskEncryption(`{"blockdevices":[` + c.devs + `]}`)
			if ok != (c.want != nil) || (ok && !reflect.DeepEqual(got, *c.want)) {
				t.Errorf("got %+v, %v; want %+v", got, ok, c.want)
			}
		})
	}
}

func TestModprobeBlocksUSBStorage(t *testing.T) {
	cases := map[string]bool{
		"blacklist usb_storage":                                           true,
		"blacklist usb-storage":                                           true,
		"install usb_storage /bin/false":                                  true,
		"install usb-storage /bin/true":                                   true,
		"install usb-storage /usr/bin/false":                              true,
		"install usb_storage /usr/bin/true":                               true,
		"# comment\n\n  install   usb-storage\t/bin/true  # x":            true,
		"#blacklist usb-storage":                                          false,
		"# install usb-storage /bin/true":                                 false,
		"install usb-storage /sbin/modprobe --ignore-install usb-storage": false,
		"install usb-storage":                                             false,
		"blacklist usb_storage_extra":                                     false,
		"options usb-storage quirks=":                                     false,
	}
	for conf, want := range cases {
		if got := modprobeBlocksUSBStorage(conf + "\n"); got != want {
			t.Errorf("%q: got %v, want %v", conf, got, want)
		}
	}
}

func TestTPMMajorVersion(t *testing.T) {
	for in, want := range map[string]string{"1\n": "1.2", "2\n": "2.0", "": "Unknown", "x": "Unknown"} {
		if got := tpmMajorVersion(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
