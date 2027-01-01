package system

import (
	"os"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// getHardwareModel reads the DMI product or board name, or the device-tree
// model of ARM boards. It is "" when the machine has none of them (containers,
// some VMs): the hostname isn't a model (#732).
func getHardwareModel() string {
	for _, path := range []string{
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/board_name",
		"/proc/device-tree/model",
	} {
		if v, err := shared.ReadFileContent(hostRoot + path); err == nil {
			if model := strings.TrimSpace(v); model != "" {
				return model
			}
		}
	}
	return ""
}

// linuxSerialCandidates are the sources of the device serial, best first.
// machine-id is not a hardware serial but is stable per install, so it
// still beats the hostname; serial_source says which one it is.
func linuxSerialCandidates() []serialCandidate {
	file := func(path string) func() (string, error) {
		return func() (string, error) { return shared.ReadFileContent(hostRoot + path) }
	}
	return []serialCandidate{
		{SerialSourceDMIProduct, file("/sys/class/dmi/id/product_serial")},
		{SerialSourceDMIChassis, file("/sys/class/dmi/id/chassis_serial")},
		{SerialSourceDMIBoard, file("/sys/class/dmi/id/board_serial")},
		{SerialSourceDmidecode, func() (string, error) {
			return runCommand("dmidecode", "-s", "system-serial-number")
		}},
		{SerialSourceMachineID, file("/etc/machine-id")},
		{SerialSourceMachineID, file("/var/lib/dbus/machine-id")},
	}
}

func getSerialInfo() (serial, source string) {
	return pickSerial(linuxSerialCandidates())
}

// getAssetTag reads the SMBIOS chassis asset tag, "" when unset or a
// placeholder.
func getAssetTag() string {
	v, err := shared.ReadFileContent(hostRoot + "/sys/class/dmi/id/chassis_asset_tag")
	if err != nil {
		return ""
	}
	return cleanIdentifier(v)
}

func getBatteryCondition() *string { return linuxBatteryCondition(shared.ReadFileContent) }

func getFQDN() *string { return fqdnValue(runCommand("hostname", "-f")) }

func getChassisType() *string { return linuxChassisType(shared.ReadFileContent) }

func getOSInformation() shared.OSInformation {
	osInfo := osInfoBase()
	if content, err := shared.ReadFileContent(hostRoot + "/etc/os-release"); err == nil {
		rel := parseOSReleaseContent(content)
		osInfo.OSName, osInfo.OSServicePack = rel.PrettyName, rel.Version
		osInfo.OSReleaseID, osInfo.OSReleaseIDLike, osInfo.OSReleaseVersionID = rel.ID, rel.IDLike, rel.VersionID
	}
	if out, err := runCommand("uname", "-r"); err == nil {
		osInfo.OSVersion = strings.TrimSpace(out)
	}
	osInfo.OSType = "Linux"
	if osInfo.OSName == "" {
		osInfo.OSName = "Linux"
	}
	return osInfo
}

func getFirmwareInfo() (firmwareType, vendor, version string) {
	if _, err := os.Stat(hostRoot + "/sys/firmware/efi"); err == nil {
		firmwareType = "UEFI"
	} else {
		firmwareType = "Legacy BIOS"
	}
	if v, err := shared.ReadFileContent(hostRoot + "/sys/class/dmi/id/bios_vendor"); err == nil {
		vendor = strings.TrimSpace(v)
	}
	if v, err := shared.ReadFileContent(hostRoot + "/sys/class/dmi/id/bios_version"); err == nil {
		version = strings.TrimSpace(v)
	}
	return
}

func getTPMVersion() string {
	if v, err := shared.ReadFileContent(hostRoot + "/sys/class/tpm/tpm0/tpm_version_major"); err == nil {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	if v, err := shared.ReadFileContent(hostRoot + "/sys/class/tpm/tpm0/device/description"); err == nil {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// getBoard reads the DMI board fields. board_serial is readable by root
// only; the agent runs as root.
func getBoard() *shared.Board {
	read := func(name string) string {
		v, _ := shared.ReadFileContent(hostRoot + "/sys/class/dmi/id/" + name)
		return v
	}
	return newBoard(read("board_vendor"), read("board_name"), read("board_serial"))
}
