//go:build linux || windows

package gpu

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// nvidiaSerialQuery asks nvidia-smi for each GPU's PCI identity and board
// serial (#611). pci.device_id and pci.sub_device_id are DDDDVVVV and
// SSSSVVVV hex ("0x248410DE"), the same values as a Windows PNPDeviceID's
// DEV_/VEN_ and SUBSYS_.
var nvidiaSerialQuery = []string{"--query-gpu=pci.bus_id,pci.device_id,pci.sub_device_id,serial", "--format=csv,noheader"}

// nvidiaRow is one GPU in nvidia-smi's answer.
type nvidiaRow struct {
	BusID       string // normalised: bb:dd.f, lower case, no domain
	DeviceID    string // DDDDVVVV, upper case
	SubDeviceID string // SSSSVVVV, upper case
	Serial      string // "" when the card has none
}

// parseNvidiaSerials parses nvidiaSerialQuery's CSV output.
func parseNvidiaSerials(out string) []nvidiaRow {
	var rows []nvidiaRow
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), ",")
		if len(f) != 4 {
			continue
		}
		rows = append(rows, nvidiaRow{
			BusID:       normalizeBusID(f[0]),
			DeviceID:    hexID(f[1]),
			SubDeviceID: hexID(f[2]),
			Serial:      nvidiaSerial(f[3]),
		})
	}
	return rows
}

// nvidiaSerial clears the values nvidia-smi prints for "no serial":
// consumer cards report 0, others [N/A] or [Not Supported].
func nvidiaSerial(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") || strings.EqualFold(s, "N/A") || strings.Trim(s, "0") == "" {
		return ""
	}
	return s
}

// hexID upper-cases an id and drops a 0x prefix.
func hexID(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	return strings.TrimPrefix(s, "0X")
}

// normalizeBusID turns a PCI address into domain:bus:device.function with
// a four-digit domain, as sysfs names it: "00000000:01:00.0" (nvidia-smi),
// "0000:01:00.0" and "01:00.0" (lspci, which leaves out domain 0) all give
// "0000:01:00.0", and the domain is kept, so 0001:01:00.0 stays apart.
func normalizeBusID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return "0000:" + s
	case 3:
		domain, err := strconv.ParseUint(parts[0], 16, 32)
		if err != nil {
			return s
		}
		return fmt.Sprintf("%04x:%s:%s", domain, parts[1], parts[2])
	}
	return s
}

var (
	pnpVendorRe    = regexp.MustCompile(`(?i)VEN_([0-9A-F]{4})`)
	pnpDeviceRe    = regexp.MustCompile(`(?i)DEV_([0-9A-F]{4})`)
	pnpSubsystemRe = regexp.MustCompile(`(?i)SUBSYS_([0-9A-F]{8})`)
)

// pnpIDs reads a PCI PNPDeviceID ("PCI\VEN_10DE&DEV_2484&SUBSYS_146710DE&
// REV_A1\4&...") into nvidia-smi's DDDDVVVV device id and the SSSSVVVV
// subsystem id; "" for a part that's missing.
func pnpIDs(pnp string) (deviceID, subsystemID string) {
	if v, d := pnpVendorRe.FindStringSubmatch(pnp), pnpDeviceRe.FindStringSubmatch(pnp); v != nil && d != nil {
		deviceID = strings.ToUpper(d[1] + v[1])
	}
	if s := pnpSubsystemRe.FindStringSubmatch(pnp); s != nil {
		subsystemID = strings.ToUpper(s[1])
	}
	return deviceID, subsystemID
}

// applyNvidiaSerialsByPCIID gives each GPU the serial of the nvidia-smi row
// with its device and subsystem id (Windows, where Win32_VideoController
// has no bus number). Two identical cards can't be told apart, so a key
// shared by several GPUs or rows gets no serial rather than a wrong one.
func applyNvidiaSerialsByPCIID(gpus []shared.GPU, rows []nvidiaRow) {
	key := func(dev, sub string) string { return dev + "/" + sub }
	gpuCount := map[string]int{}
	for _, g := range gpus {
		dev, sub := pnpIDs(g.HardwareID)
		gpuCount[key(dev, sub)]++
	}
	rowCount := map[string]int{}
	serials := map[string]string{}
	for _, r := range rows {
		k := key(r.DeviceID, r.SubDeviceID)
		rowCount[k]++
		serials[k] = r.Serial
	}
	for i := range gpus {
		dev, sub := pnpIDs(gpus[i].HardwareID)
		if dev == "" || sub == "" {
			continue
		}
		if k := key(dev, sub); gpuCount[k] == 1 && rowCount[k] == 1 {
			gpus[i].Serial = serials[k]
		}
	}
}
