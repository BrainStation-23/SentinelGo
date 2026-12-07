package system

import (
	"fmt"
	"os"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

func getHardwareModel() string {
	for _, path := range []string{
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/board_name",
		"/sys/class/dmi/id/chassis_type",
	} {
		if model, err := shared.ReadFileContent(path); err == nil && model != "" {
			return strings.TrimSpace(model)
		}
	}
	hostname, _ := os.Hostname()
	return hostname
}

// linuxSerialCandidates are the sources of the device serial, best first.
// machine-id is not a hardware serial but is stable per install, so it
// still beats the hostname; serial_source says which one it is.
func linuxSerialCandidates() []serialCandidate {
	file := func(path string) func() (string, error) {
		return func() (string, error) { return shared.ReadFileContent(path) }
	}
	return []serialCandidate{
		{SerialSourceDMIProduct, file("/sys/class/dmi/id/product_serial")},
		{SerialSourceDMIChassis, file("/sys/class/dmi/id/chassis_serial")},
		{SerialSourceDMIBoard, file("/sys/class/dmi/id/board_serial")},
		{SerialSourceDmidecode, func() (string, error) {
			return shared.RunCommand("dmidecode", "-s", "system-serial-number")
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
	v, err := shared.ReadFileContent("/sys/class/dmi/id/chassis_asset_tag")
	if err != nil {
		return ""
	}
	return cleanIdentifier(v)
}

func getBatteryCondition() string {
	for _, bat := range []string{"BAT0", "BAT1"} {
		status, err := shared.ReadFileContent("/sys/class/power_supply/" + bat + "/status")
		if err != nil {
			continue
		}
		status = strings.TrimSpace(status)
		if status == "" {
			continue
		}
		if capacity, err := shared.ReadFileContent("/sys/class/power_supply/" + bat + "/capacity"); err == nil {
			return fmt.Sprintf("%s (%s%%)", status, strings.TrimSpace(capacity))
		}
		return status
	}
	return "No Battery"
}

func getFQDN() string {
	if output, err := shared.RunCommand("hostname", "-f"); err == nil {
		if fqdn := strings.TrimSpace(output); fqdn != "" {
			return fqdn
		}
	}
	h, _ := os.Hostname()
	return h
}

func getChassisType() string {
	typeCode, _ := shared.ReadFileContent("/sys/class/dmi/id/chassis_type")
	productName, _ := shared.ReadFileContent("/sys/class/dmi/id/product_name")
	if result := parseLinuxChassisType(typeCode, productName); result != "" {
		return result
	}
	if containsVM(strings.ToLower(productName)) {
		return "VM"
	}
	return "Other"
}

func getOSInformation() shared.OSInformation {
	osInfo := osInfoBase()
	if content, err := shared.ReadFileContent("/etc/os-release"); err == nil {
		rel := parseOSReleaseContent(content)
		osInfo.OSName, osInfo.OSServicePack = rel.PrettyName, rel.Version
		osInfo.OSReleaseID, osInfo.OSReleaseIDLike, osInfo.OSReleaseVersionID = rel.ID, rel.IDLike, rel.VersionID
	}
	if out, err := shared.RunCommand("uname", "-r"); err == nil {
		osInfo.OSVersion = strings.TrimSpace(out)
	}
	osInfo.OSType = "Linux"
	if osInfo.OSName == "" {
		osInfo.OSName = "Linux"
	}
	return osInfo
}

func getFirmwareInfo() (firmwareType, vendor, version string) {
	if _, err := os.Stat("/sys/firmware/efi"); err == nil {
		firmwareType = "UEFI"
	} else {
		firmwareType = "Legacy BIOS"
	}
	if v, err := shared.ReadFileContent("/sys/class/dmi/id/bios_vendor"); err == nil {
		vendor = strings.TrimSpace(v)
	}
	if v, err := shared.ReadFileContent("/sys/class/dmi/id/bios_version"); err == nil {
		version = strings.TrimSpace(v)
	}
	return
}

func getTPMVersion() string {
	if v, err := shared.ReadFileContent("/sys/class/tpm/tpm0/tpm_version_major"); err == nil {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	if v, err := shared.ReadFileContent("/sys/class/tpm/tpm0/device/description"); err == nil {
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
		v, _ := shared.ReadFileContent("/sys/class/dmi/id/" + name)
		return v
	}
	return newBoard(read("board_vendor"), read("board_name"), read("board_serial"))
}
