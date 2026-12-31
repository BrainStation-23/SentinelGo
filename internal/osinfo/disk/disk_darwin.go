package disk

import (
	"encoding/json"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// runCommand runs the OS tools; a variable so tests can make them fail.
var runCommand = shared.RunCommand

func getDisks() []shared.DiskDevice {
	var disks []shared.DiskDevice

	output, err := runCommand("system_profiler", "SPStorageDataType", "-json")
	if err != nil {
		return disks
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return disks
	}
	storageRaw, ok := result["SPStorageDataType"]
	if !ok {
		return disks
	}
	storageArr, ok := storageRaw.([]any)
	if !ok {
		return disks
	}

	// FileVault and T2/Apple Silicon are system-wide properties — computed once outside the loop.
	fdesetup, fdeErr := runCommand("fdesetup", "status")
	encStatus, encType := macSystemEncryption(fdesetup, fdeErr)
	layout := macDiskLayout(fdesetup)

	for _, s := range storageArr {
		sm, ok := s.(map[string]any)
		if !ok {
			continue
		}
		entry := parseMacStorageEntry(sm)
		pd := parseMacPhysicalDrive(sm)
		disks = append(disks, buildMacDiskDevice(entry, pd, encStatus, encType, layout))
	}
	return deduplicateBySerial(disks)
}

// macDiskLayout reads every physical disk's partitions and APFS volumes from
// diskutil. fdesetup is `fdesetup status` output. On failure the layout is
// empty and disks report no partitions.
func macDiskLayout(fdesetup string) macLayout {
	listOut, err := runCommand("diskutil", "list", "-plist")
	if err != nil {
		return macLayout{}
	}
	list, ok := shared.PlistFromOutput(listOut)
	if !ok {
		return macLayout{}
	}
	// Without APFS data the physical partitions are still listed.
	var apfs any
	if apfsOut, err := runCommand("diskutil", "apfs", "list", "-plist"); err == nil {
		apfs, _ = shared.PlistFromOutput(apfsOut)
	}
	return parseMacLayout(list, apfs, fdesetup)
}

// macSystemEncryption reports FileVault status and, when enabled, whether the
// encryption is hardware- or software-backed. FileVault and T2/Apple Silicon are
// system-wide properties, so this is queried once rather than per storage entry.
// out and err are the result of `fdesetup status`.
func macSystemEncryption(out string, err error) (status, encType string) {
	status, encType = "unknown", "unknown"
	if err != nil {
		return status, encType
	}

	lower := strings.ToLower(out)
	switch {
	case strings.Contains(lower, "filevault is on"):
		status = "enabled"
	case strings.Contains(lower, "filevault is off"):
		status = "disabled"
		encType = "none"
	}
	if status != "enabled" {
		return status, encType
	}

	if ibridgeOut, err := runCommand("system_profiler", "SPiBridgeDataType", "-json"); err == nil {
		if strings.Contains(ibridgeOut, "ibridge_model_name") {
			encType = "hardware"
		} else {
			encType = "software"
		}
	}
	return status, encType
}
