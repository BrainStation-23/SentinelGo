package osinfo

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	psnet "github.com/shirou/gopsutil/v4/net"

	"sentinelgo/internal/config"
	audiopkg "sentinelgo/internal/osinfo/audio"
	batterypkg "sentinelgo/internal/osinfo/battery"
	cpupkg "sentinelgo/internal/osinfo/cpu"
	diskpkg "sentinelgo/internal/osinfo/disk"
	displaypkg "sentinelgo/internal/osinfo/display"
	gpupkg "sentinelgo/internal/osinfo/gpu"
	mdmpkg "sentinelgo/internal/osinfo/mdm"
	networkpkg "sentinelgo/internal/osinfo/network"
	peripheralspkg "sentinelgo/internal/osinfo/peripherals"
	printerspkg "sentinelgo/internal/osinfo/printers"
	rampkg "sentinelgo/internal/osinfo/ram"
	securitypkg "sentinelgo/internal/osinfo/security"
	"sentinelgo/internal/osinfo/shared"
	systempkg "sentinelgo/internal/osinfo/system"
	userspkg "sentinelgo/internal/osinfo/users"
)

// Collect gathers comprehensive system information including OS, CPU,
// memory, disk, and network details, for a CLI command: it loads the
// system-wide config. The service uses CollectFor with its own.
func Collect() *shared.SystemInfo {
	cfg, err := config.Load("")
	if err != nil {
		cfg = &config.Config{}
	}
	return CollectFor(cfg)
}

// CollectFor is Collect with the config the agent already has. Loading it
// again on every inventory run repeated the load's side effects: the
// migration and owner checks, a systemd-creds decrypt, its log lines (#623
// review).
//
// The collectors run as named steps, collectWorkers at a time (#677). Each
// step writes only its own fields, recovers its own panic (leaving those
// fields empty) and is timed; LastTimings returns the times of the latest run.
func CollectFor(cfg *config.Config) *shared.SystemInfo {
	if cfg == nil {
		cfg = &config.Config{}
	}

	start := time.Now()
	hInfo, err := host.Info()
	if err != nil || hInfo == nil {
		return nil
	}
	si := &shared.SystemInfo{
		Timestamp:    time.Now().UTC(),
		Hostname:     hInfo.Hostname,
		Uptime:       hInfo.Uptime,
		AgentVersion: cfg.CurrentVersion,
	}

	timings := runSteps(si, collectStepsFn(cfg), collectWorkers)
	logTimings(time.Since(start), timings)
	setLastTimings(timings)
	return si
}

// collectWorkers is how many collectors run at once. A few, not all: on
// Windows most of them start a PowerShell process. A var so tests can change it.
var collectWorkers = 4

// collectStepsFn is collectSteps; tests replace it to run CollectFor without
// the real collectors.
var collectStepsFn = collectSteps

// step is one collector. run writes only the SystemInfo fields it owns, so
// steps can run concurrently.
type step struct {
	name string
	run  func(si *shared.SystemInfo)
}

// collectSteps lists the collectors. The order is the start order; the slow
// ones on Windows (security, users) go first.
func collectSteps(cfg *config.Config) []step {
	return []step{
		{"security", func(si *shared.SystemInfo) { si.SecurityInfo = securitypkg.Collect() }},
		{"local_users", func(si *shared.SystemInfo) { si.LocalUsers = userspkg.Get() }},
		{"user_identity", func(si *shared.SystemInfo) { si.UserIdentity = userspkg.Identity() }},
		{"mdm", func(si *shared.SystemInfo) { si.MDM = mdmpkg.Collect(cfg.MDMHost) }},
		{"cpu", func(si *shared.SystemInfo) {
			r := cpupkg.Get()
			si.CPU, si.CPUInfoDetailed = r.Info, r.Detailed
		}},
		{"memory", func(si *shared.SystemInfo) {
			m, err := mem.VirtualMemory()
			if err != nil || m == nil {
				log.Printf("osinfo: failed to read memory info: %v", err)
				return
			}
			si.Memory = shared.MemoryInfo{Total: m.Total, Used: m.Used, Free: m.Free, Usage: m.UsedPercent}
		}},
		{"disk_usage", func(si *shared.SystemInfo) {
			d, err := disk.Usage("/")
			if err != nil || d == nil {
				log.Printf("osinfo: failed to read disk usage for /: %v", err)
				return
			}
			si.Disk = shared.DiskInfo{Total: d.Total, Used: d.Used, Free: d.Free}
		}},
		{"network", func(si *shared.SystemInfo) { si.Network, si.MACAddress = networkStats() }},
		{"firmware", func(si *shared.SystemInfo) {
			si.FirmwareType, si.FirmwareVendor, si.FirmwareVersion = systempkg.GetFirmwareInfo()
		}},
		{"os_information", func(si *shared.SystemInfo) {
			si.OSInformation = systempkg.GetOSInformation()
			si.KernelVersion = si.OSInformation.OSVersion
		}},
		{"serial", func(si *shared.SystemInfo) { si.SerialNumber, si.SerialSource = systempkg.GetSerialInfo() }},
		{"asset_tag", func(si *shared.SystemInfo) { si.AssetTag = systempkg.GetAssetTag() }},
		{"hardware_model", func(si *shared.SystemInfo) { si.HardwareModel = systempkg.GetHardwareModel() }},
		{"osquery_version", func(si *shared.SystemInfo) { si.OSQueryVersion = systempkg.GetOSQueryVersion() }},
		{"battery_condition", func(si *shared.SystemInfo) { si.BatteryCondition = systempkg.GetBatteryCondition() }},
		{"fqdn", func(si *shared.SystemInfo) { si.FQDN = systempkg.GetFQDN() }},
		{"chassis_type", func(si *shared.SystemInfo) { si.ChassisType = systempkg.GetChassisType() }},
		{"gpus", func(si *shared.SystemInfo) { si.GPUs = gpupkg.Get() }},
		{"rams", func(si *shared.SystemInfo) { si.RAMs = rampkg.Get() }},
		{"disks", func(si *shared.SystemInfo) { si.Disks = diskpkg.Get() }},
		{"tpm", func(si *shared.SystemInfo) { si.TPMVersion = systempkg.GetTPMVersion() }},
		{"network_adapters", func(si *shared.SystemInfo) { si.NetworkAdapters = networkpkg.Get() }},
		{"peripherals", func(si *shared.SystemInfo) { si.Peripherals = peripheralspkg.Get() }},
		{"displays", func(si *shared.SystemInfo) { si.Displays = displaypkg.Get() }},
		{"audio", func(si *shared.SystemInfo) { si.AudioDevices = audiopkg.Get() }},
		{"printers", func(si *shared.SystemInfo) { si.Printers = printerspkg.Get() }},
		{"board", func(si *shared.SystemInfo) { si.Board = systempkg.GetBoard() }},
		{"batteries", func(si *shared.SystemInfo) { si.Batteries = batterypkg.Get() }},
	}
}

// networkStats returns the per-interface counters and the primary MAC address.
func networkStats() ([]shared.NetInfo, string) {
	netInfo, err := psnet.IOCounters(true)
	if err != nil {
		log.Printf("osinfo: failed to read network counters: %v", err)
	}
	netInterfaces, err := psnet.Interfaces()
	if err != nil {
		log.Printf("osinfo: failed to read network interfaces: %v", err)
	}
	var stats []shared.NetInfo
	for _, ni := range netInfo {
		var macAddr string
		for _, iface := range netInterfaces {
			if iface.Name == ni.Name {
				macAddr = iface.HardwareAddr
				break
			}
		}
		stats = append(stats, shared.NetInfo{
			Name:      ni.Name,
			BytesSent: ni.BytesSent,
			BytesRecv: ni.BytesRecv,
			MACAddr:   macAddr,
		})
	}
	return stats, networkpkg.GetPrimaryMACAddress(netInterfaces)
}

// Timing is how long one collector took on the latest run.
type Timing struct {
	Name     string `json:"name"`
	Millis   int64  `json:"ms"`
	Panicked bool   `json:"panicked,omitempty"`
}

// runSteps runs steps on si, workers at a time, and returns each step's
// timing in step order. A step that panics is logged and leaves its fields
// empty; the other steps still run.
func runSteps(si *shared.SystemInfo, steps []step, workers int) []Timing {
	if workers < 1 {
		workers = 1
	}
	timings := make([]Timing, len(steps))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(steps)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				timings[i] = runStep(si, steps[i])
			}
		}()
	}
	for i := range steps {
		next <- i
	}
	close(next)
	wg.Wait()
	return timings
}

// runStep runs one step, timing it and recovering a panic.
func runStep(si *shared.SystemInfo, st step) (t Timing) {
	t.Name = st.name
	start := time.Now()
	defer func() {
		t.Millis = time.Since(start).Milliseconds()
		if r := recover(); r != nil {
			t.Panicked = true
			log.Printf("osinfo: collector %s panicked (recovered, its fields stay empty): %v", st.name, r)
		}
	}()
	st.run(si)
	return t
}

// logTimings logs the total time and the slowest collectors.
func logTimings(total time.Duration, timings []Timing) {
	sorted := slices.Clone(timings)
	slices.SortFunc(sorted, func(a, b Timing) int { return int(b.Millis - a.Millis) })
	var parts []string
	for _, t := range sorted[:min(3, len(sorted))] {
		parts = append(parts, fmt.Sprintf("%s %dms", t.Name, t.Millis))
	}
	log.Printf("osinfo: collected in %v (%d at a time); slowest: %s",
		total.Round(time.Millisecond), collectWorkers, strings.Join(parts, ", "))
}

var (
	timingsMu   sync.Mutex
	lastTimings []Timing
)

func setLastTimings(t []Timing) {
	timingsMu.Lock()
	defer timingsMu.Unlock()
	lastTimings = t
}

// LastTimings returns each collector's time on the latest CollectFor, in
// start order (for -debug-dump). Nil before the first run.
func LastTimings() []Timing {
	timingsMu.Lock()
	defer timingsMu.Unlock()
	return slices.Clone(lastTimings)
}

// ErrCollectTimeout is returned by CollectWithTimeout when collection takes
// longer than its timeout.
var ErrCollectTimeout = errors.New("osinfo: collection timed out")

// CollectWithTimeout runs CollectFor, bounded by timeout and ctx (see
// CollectBounded).
func CollectWithTimeout(ctx context.Context, cfg *config.Config, timeout time.Duration) (*shared.SystemInfo, error) {
	return CollectBounded(ctx, timeout, func() *shared.SystemInfo { return CollectFor(cfg) })
}

// CollectBounded runs collect in its own goroutine, bounded by timeout and
// ctx. A panic in collect is recovered and returned as an error: before #677
// a panic in this goroutine, outside the caller's recover, crashed the agent.
// On timeout collect keeps running in the background and its result is
// dropped. A nil result is an error.
func CollectBounded(ctx context.Context, timeout time.Duration, collect func() *shared.SystemInfo) (*shared.SystemInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type result struct {
		info *shared.SystemInfo
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{err: fmt.Errorf("osinfo: collection panicked: %v", r)}
			}
		}()
		ch <- result{info: collect()}
	}()

	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w after %v", ErrCollectTimeout, timeout)
		}
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		if r.info == nil {
			return nil, errors.New("osinfo: system info collection returned no data")
		}
		return r.info, nil
	}
}
