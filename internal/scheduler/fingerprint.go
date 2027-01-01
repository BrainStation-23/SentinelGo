package scheduler

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"runtime"
	"slices"
	"time"

	"sentinelgo/internal/osinfo/shared"
)

// The inventory change check (#720). Values that move on an idle device are
// left out of the fingerprint or rounded, so they don't cause an upload on
// every cycle. The payload always carries them in full, and the hourly forced
// resend keeps the server's copy fresh.
//
// None of the helpers modifies its argument: the same SystemInfo is uploaded.

// sysInfoFingerprint hashes the stable (non-volatile) fields of SystemInfo.
// Volatile fields (CPU/memory/disk usage, uptime, timestamp, battery
// condition) are not part of it.
func sysInfoFingerprint(s *shared.SystemInfo) string {
	data, _ := json.Marshal(struct {
		Hostname        string
		SerialNumber    string
		SerialSource    string
		AssetTag        string
		HardwareModel   string
		MACAddress      string
		FQDN            *string
		ChassisType     *string
		KernelVersion   string
		FirmwareType    string
		FirmwareVendor  string
		FirmwareVersion string
		TPMVersion      string
		OSInformation   any
		CPUInfoDetailed any
		RAMs            any
		Disks           any
		NetworkAdapters any
		LocalUsers      any
		UserIdentity    any
		SecurityInfo    any
		GPUs            any
		Displays        any
		AudioDevices    any
		Printers        any
		Peripherals     any
		MDM             any
		Board           any
		Batteries       any
	}{
		Hostname:        s.Hostname,
		SerialNumber:    s.SerialNumber,
		SerialSource:    s.SerialSource,
		AssetTag:        s.AssetTag,
		HardwareModel:   s.HardwareModel,
		MACAddress:      s.MACAddress,
		FQDN:            s.FQDN,
		ChassisType:     s.ChassisType,
		KernelVersion:   s.KernelVersion,
		FirmwareType:    s.FirmwareType,
		FirmwareVendor:  s.FirmwareVendor,
		FirmwareVersion: s.FirmwareVersion,
		TPMVersion:      s.TPMVersion,
		OSInformation:   stableOSInformation(s.OSInformation),
		CPUInfoDetailed: stableCPU(s.CPUInfoDetailed),
		RAMs:            s.RAMs,
		Disks:           stableDisks(s.Disks),
		NetworkAdapters: stableAdapters(s.NetworkAdapters),
		LocalUsers:      s.LocalUsers,
		UserIdentity:    s.UserIdentity,
		SecurityInfo:    stableSecurityInfo(s.SecurityInfo, ephemeralPortStart(runtime.GOOS)),
		GPUs:            s.GPUs,
		Displays:        s.Displays,
		AudioDevices:    s.AudioDevices,
		Printers:        s.Printers,
		Peripherals:     s.Peripherals,
		MDM:             stableMDM(s.MDM),
		Board:           s.Board,
		Batteries:       stableBatteries(s.Batteries),
	})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// stableMDM is the MDM block without its collection time, which changes on
// every run.
func stableMDM(m *shared.MDMInfo) *shared.MDMInfo {
	if m == nil {
		return nil
	}
	c := *m
	c.CollectedAt = time.Time{}
	return &c
}

// bootTimeStep rounds the boot time: the OS derives it from the clock, so it
// can shift by a second between reads. A reboot moves it further.
const bootTimeStep = time.Minute

// stableOSInformation drops the "5 minutes ago" boot time and rounds the exact
// one.
func stableOSInformation(o shared.OSInformation) shared.OSInformation {
	o.OSLastBootTime.Relative = ""
	if t, err := time.Parse(time.RFC3339, o.OSLastBootTime.DateTime); err == nil {
		o.OSLastBootTime.DateTime = shared.ISOTime(t.Round(bootTimeStep))
	}
	return o
}

// stableCPU drops the clock speed: a Linux host without frequency scaling (most
// VMs) reports the current one. The processor name tells CPUs apart.
func stableCPU(c shared.CPUInfoDetailed) shared.CPUInfoDetailed {
	c.ClockSpeed = ""
	return c
}

// freeSpaceStep is the least a disk's free space must move to count.
const freeSpaceStep = 1 << 30

// roundFree rounds free space to 1 GiB, or to 1% of the capacity when that is
// more.
func roundFree(free, capacity uint64) uint64 {
	step := max(freeSpaceStep, capacity/100)
	return (free + step/2) / step
}

func stableDisks(disks []shared.DiskDevice) []shared.DiskDevice {
	out := slices.Clone(disks)
	for i := range out {
		d := &out[i]
		d.FreeCapacity = roundFree(d.FreeCapacity, d.Capacity)
		d.Partitions = slices.Clone(d.Partitions)
		for j := range d.Partitions {
			p := &d.Partitions[j]
			p.FreeBytes = roundFree(p.FreeBytes, p.SizeBytes)
		}
	}
	return out
}

// stableAdapters drops the Wi-Fi signal strength and link rate, which follow
// each other up and down all the time.
func stableAdapters(adapters []shared.NetAdapter) []shared.NetAdapter {
	out := slices.Clone(adapters)
	for i := range out {
		a := &out[i]
		if a.WiFi != nil {
			w := *a.WiFi
			w.SignalStrength = 0
			a.WiFi = &w
		}
		if a.WiFi != nil || a.AdapterType == "WiFi" {
			a.SpeedMbps = 0
		}
	}
	return out
}

// stableBatteries rounds the full-charge capacity, which the battery
// controller re-estimates as it charges, to 2% of the design capacity.
func stableBatteries(batteries []shared.Battery) []shared.Battery {
	round := func(full, design int64) int64 {
		if step := design / 50; step > 0 {
			return (full + step/2) / step
		}
		return full
	}
	out := slices.Clone(batteries)
	for i := range out {
		b := &out[i]
		b.FullChargeCapacityMWh = round(b.FullChargeCapacityMWh, b.DesignCapacityMWh)
		b.FullChargeCapacityMAh = round(b.FullChargeCapacityMAh, b.DesignCapacityMAh)
	}
	return out
}

// ephemeralPortStart is the first port the OS hands out by itself: sockets
// from there up come and go with ordinary programs.
func ephemeralPortStart(goos string) uint16 {
	if goos == "linux" {
		return 32768 // net.ipv4.ip_local_port_range default
	}
	return 49152 // IANA range: Windows, macOS
}

// stableSecurityInfo returns sec with the time sync reduced to its state and
// source (the offset and last sync time differ on every reading) and the
// listening ports to the lasting ones.
func stableSecurityInfo(sec shared.SecurityInfo, ephemeral uint16) shared.SecurityInfo {
	if sec.TimeSync != nil {
		sec.TimeSync = &shared.TimeSyncInfo{Enabled: sec.TimeSync.Enabled, Source: sec.TimeSync.Source}
	}
	sec.ListeningPorts = stablePorts(sec.ListeningPorts, ephemeral)
	// Counts and names derived from every port, the short-lived ones too. The
	// remote-access and risky services stay: a change there matters.
	sec.NetworkExposureAccess.TotalListeningPorts = 0
	sec.NetworkExposureAccess.PubliclyBoundPorts = 0
	sec.NetworkExposureAccess.ActiveNetworkServices = nil
	return sec
}

// stablePorts keeps the ports below the ephemeral range, without the process
// ID, once each and in a fixed order.
func stablePorts(ports []shared.ListeningPort, ephemeral uint16) []shared.ListeningPort {
	var out []shared.ListeningPort
	for _, p := range ports {
		if p.Port >= ephemeral {
			continue
		}
		p.ProcessID, p.ProcessPath = 0, ""
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b shared.ListeningPort) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol),
			cmp.Compare(a.Address, b.Address), cmp.Compare(a.ProcessName, b.ProcessName))
	})
	return slices.CompactFunc(out, func(a, b shared.ListeningPort) bool { return reflect.DeepEqual(a, b) })
}
