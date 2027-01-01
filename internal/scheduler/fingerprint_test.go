package scheduler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/osinfo/shared"
)

const gib = uint64(1) << 30

// idleDevice is an inventory with every kind of value that moves by itself.
func idleDevice() *shared.SystemInfo {
	return &shared.SystemInfo{
		Hostname:         "pc-1",
		FQDN:             shared.String("pc-1.corp.example"),
		BatteryCondition: shared.String("Discharging (80%)"),
		OSInformation: shared.OSInformation{OSVersion: "10.0", OSLastBootTime: shared.OSLastBootTime{
			Relative: "3 hours ago", DateTime: "2026-12-31T05:00:10Z"}},
		CPUInfoDetailed: shared.CPUInfoDetailed{Processor: "Core i7", ClockSpeed: "2400 MHz"},
		Disks: []shared.DiskDevice{{SerialNumber: "D1", Capacity: 500 * gib, FreeCapacity: 200 * gib,
			Partitions: []shared.DiskPartition{{DriveLetter: "C", SizeBytes: 499 * gib, FreeBytes: 200 * gib}}}},
		NetworkAdapters: []shared.NetAdapter{{InterfaceName: "wlan0", AdapterType: "WiFi", SpeedMbps: 866,
			WiFi: &shared.WiFiInfo{SSID: "office", SignalStrength: -51}}},
		LocalUsers: []shared.UserWithGroup{{Username: "alice"}},
		Batteries:  []shared.Battery{{Serial: "B1", DesignCapacityMAh: 5000, FullChargeCapacityMAh: 4100}},
		SecurityInfo: shared.SecurityInfo{
			FirewallEnabled: shared.Bool(true),
			TimeSync:        &shared.TimeSyncInfo{Enabled: shared.Bool(true), Source: "pool", OffsetMS: shared.Int64(3)},
			ListeningPorts: []shared.ListeningPort{
				{Protocol: "tcp", Port: 22, Address: "0.0.0.0", ProcessName: "sshd", ProcessID: 100,
					Exposure: &shared.PortExposure{IPv4: &shared.FamilyExposure{Firewall: "blocked"}}},
				{Protocol: "tcp", Port: 445, Address: "0.0.0.0", ProcessName: "smbd", ProcessID: 101},
				{Protocol: "udp", Port: 61000, Address: "0.0.0.0", ProcessName: "browser", ProcessID: 102},
			},
			NetworkExposureAccess: shared.NetworkExposureAccessInfo{TotalListeningPorts: 3, PubliclyBoundPorts: 3,
				ActiveNetworkServices: []string{"browser", "smbd", "sshd"}},
		},
	}
}

// Values that move on an idle device don't cause an upload (#720).
func TestSysInfoFingerprint_IdleDeviceIsStable(t *testing.T) {
	base := sysInfoFingerprint(idleDevice())
	for name, change := range map[string]func(*shared.SystemInfo){
		"free space":      func(s *shared.SystemInfo) { s.Disks[0].FreeCapacity -= 300 << 20 },
		"partition free":  func(s *shared.SystemInfo) { s.Disks[0].Partitions[0].FreeBytes -= 300 << 20 },
		"clock offset":    func(s *shared.SystemInfo) { s.SecurityInfo.TimeSync.OffsetMS = shared.Int64(-9) },
		"boot age":        func(s *shared.SystemInfo) { s.OSInformation.OSLastBootTime.Relative = "4 hours ago" },
		"boot jitter":     func(s *shared.SystemInfo) { s.OSInformation.OSLastBootTime.DateTime = "2026-12-31T05:00:11Z" },
		"CPU clock":       func(s *shared.SystemInfo) { s.CPUInfoDetailed.ClockSpeed = "3100 MHz" },
		"Wi-Fi signal":    func(s *shared.SystemInfo) { s.NetworkAdapters[0].WiFi.SignalStrength = -60 },
		"Wi-Fi rate":      func(s *shared.SystemInfo) { s.NetworkAdapters[0].SpeedMbps = 433 },
		"battery charge":  func(s *shared.SystemInfo) { s.BatteryCondition = shared.String("Discharging (79%)") },
		"battery gauge":   func(s *shared.SystemInfo) { s.Batteries[0].FullChargeCapacityMAh = 4110 },
		"process restart": func(s *shared.SystemInfo) { s.SecurityInfo.ListeningPorts[0].ProcessID = 999 },
		"second worker": func(s *shared.SystemInfo) {
			p := s.SecurityInfo.ListeningPorts[0]
			p.ProcessID, p.ProcessPath = 103, "/usr/sbin/sshd"
			p.Exposure = &shared.PortExposure{IPv4: &shared.FamilyExposure{Firewall: "blocked"}}
			s.SecurityInfo.ListeningPorts = append(s.SecurityInfo.ListeningPorts, p)
		},
		"verdict of an ephemeral port": func(s *shared.SystemInfo) {
			s.SecurityInfo.ListeningPorts[2].Exposure = &shared.PortExposure{IPv4: &shared.FamilyExposure{Firewall: "allowed"}}
		},
		"port order": func(s *shared.SystemInfo) {
			p := s.SecurityInfo.ListeningPorts
			p[0], p[1] = p[1], p[0]
		},
		"ephemeral port": func(s *shared.SystemInfo) {
			s.SecurityInfo.ListeningPorts = s.SecurityInfo.ListeningPorts[:2]
			s.SecurityInfo.NetworkExposureAccess.TotalListeningPorts = 2
			s.SecurityInfo.NetworkExposureAccess.PubliclyBoundPorts = 2
			s.SecurityInfo.NetworkExposureAccess.ActiveNetworkServices = []string{"smbd", "sshd"}
		},
	} {
		s := idleDevice()
		change(s)
		if sysInfoFingerprint(s) != base {
			t.Errorf("%s alone changed the fingerprint; an idle device would upload every cycle", name)
		}
	}
}

// Real changes still upload at once (#720).
func TestSysInfoFingerprint_RealChangesCount(t *testing.T) {
	base := sysInfoFingerprint(idleDevice())
	for name, change := range map[string]func(*shared.SystemInfo){
		"hostname":        func(s *shared.SystemInfo) { s.Hostname = "pc-2" },
		"domain left":     func(s *shared.SystemInfo) { s.FQDN = shared.String("") },
		"new disk":        func(s *shared.SystemInfo) { s.Disks = append(s.Disks, shared.DiskDevice{SerialNumber: "D2"}) },
		"disk filling":    func(s *shared.SystemInfo) { s.Disks[0].FreeCapacity -= 20 * gib },
		"firewall off":    func(s *shared.SystemInfo) { s.SecurityInfo.FirewallEnabled = shared.Bool(false) },
		"user added":      func(s *shared.SystemInfo) { s.LocalUsers = append(s.LocalUsers, shared.UserWithGroup{Username: "bob"}) },
		"reboot":          func(s *shared.SystemInfo) { s.OSInformation.OSLastBootTime.DateTime = "2026-12-31T07:30:00Z" },
		"time sync off":   func(s *shared.SystemInfo) { s.SecurityInfo.TimeSync.Enabled = shared.Bool(false) },
		"other network":   func(s *shared.SystemInfo) { s.NetworkAdapters[0].WiFi.SSID = "home" },
		"worn battery":    func(s *shared.SystemInfo) { s.Batteries[0].FullChargeCapacityMAh = 3700 },
		"service opened":  func(s *shared.SystemInfo) { s.SecurityInfo.ListeningPorts[1].Port = 3389 },
		"verdict changed": func(s *shared.SystemInfo) { s.SecurityInfo.ListeningPorts[0].Exposure.IPv4.Firewall = "allowed" },
		"IPv6 verdict added": func(s *shared.SystemInfo) {
			s.SecurityInfo.ListeningPorts[0].Exposure.IPv6 = &shared.FamilyExposure{Firewall: "blocked"}
		},
		"published by Docker": func(s *shared.SystemInfo) { s.SecurityInfo.ListeningPorts[1].PublishedBy = "docker" },
		"risky service": func(s *shared.SystemInfo) {
			s.SecurityInfo.NetworkExposureAccess.RiskyServices = []shared.RiskyService{{Name: "RDP", Port: 3389}}
		},
	} {
		s := idleDevice()
		change(s)
		if sysInfoFingerprint(s) == base {
			t.Errorf("%s left the fingerprint unchanged", name)
		}
	}
}

// The payload is uploaded after it was fingerprinted, so it must be untouched.
func TestSysInfoFingerprint_LeavesThePayloadAlone(t *testing.T) {
	s := idleDevice()
	sysInfoFingerprint(s)
	if !reflect.DeepEqual(s, idleDevice()) {
		t.Errorf("fingerprinting modified the inventory: %+v", s)
	}
}

func TestEphemeralPortStart(t *testing.T) {
	ports := []shared.ListeningPort{{Port: 33060}, {Port: 50000}}
	if got := stablePorts(ports, ephemeralPortStart("linux")); len(got) != 0 {
		t.Errorf("linux keeps %v, want none", got)
	}
	if got := stablePorts(ports, ephemeralPortStart("windows")); len(got) != 1 || got[0].Port != 33060 {
		t.Errorf("windows keeps %v, want 33060", got)
	}
}

// After a 4xx, the next upload carries last_rejected_upload; the one after an
// accepted upload doesn't (#723).
func TestHandleAgentInfoUpdate_ReportsRejectedUpload(t *testing.T) {
	stubAgentInfoState(t)
	var uploads []map[string]json.RawMessage
	reject := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Payload map[string]json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("decode: %v", err)
		}
		uploads = append(uploads, req.Payload)
		w.Header().Set("Content-Type", "application/json")
		if reject {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"22P02","message":"invalid input syntax: \"pc-1\""}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()
	cfg := schedTestConfig()
	cfg.SupabaseURL = srv.URL

	run := func(host string) {
		t.Helper()
		fakeAgentInfo(t, &shared.SystemInfo{Hostname: host}, nil)
		if err := handleAgentInfoUpdate(context.Background(), cfg, nil); err != nil {
			t.Fatal(err)
		}
	}
	run("pc-1")
	run("pc-1") // unchanged: the rejected payload isn't resent every tick
	if len(uploads) != 1 {
		t.Fatalf("%d uploads, want 1", len(uploads))
	}
	reject = false
	run("pc-2")
	run("pc-3")
	if len(uploads) != 3 {
		t.Fatalf("%d uploads, want 3", len(uploads))
	}

	const key = "last_rejected_upload"
	if _, ok := uploads[0][key]; ok {
		t.Error("the first upload reports a rejection")
	}
	var got shared.RejectedUpload
	if err := json.Unmarshal(uploads[1][key], &got); err != nil {
		t.Fatalf("%s = %s: %v", key, uploads[1][key], err)
	}
	if _, err := time.Parse(time.RFC3339, got.At); err != nil {
		t.Errorf("at = %q: %v", got.At, err)
	}
	got.At = ""
	if want := (shared.RejectedUpload{RPC: "agent_enqueue_inventory", Status: 400, Code: "22P02"}); got != want {
		t.Errorf("%s = %+v, want %+v", key, got, want)
	}
	if v, ok := uploads[2][key]; ok {
		t.Errorf("still reported after an accepted upload: %s", v)
	}
}

// stubAgentInfoState gives the test a clean upload state and no updater side
// effects.
func stubAgentInfoState(t *testing.T) {
	t.Helper()
	reset := func() {
		agentInfoMu.Lock()
		defer agentInfoMu.Unlock()
		agentLastHash, agentLastForce, agentLastRejected = "", time.Time{}, nil
	}
	reset()
	confirm, retire := confirmHealthyFn, retireImportsFn
	confirmHealthyFn = func(*config.Config) {}
	retireImportsFn = func(*config.Config) error { return nil }
	t.Cleanup(func() {
		reset()
		confirmHealthyFn, retireImportsFn = confirm, retire
	})
}
