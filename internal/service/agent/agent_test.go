package agent_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/constants"
	"sentinelgo/internal/osinfo/shared"
	"sentinelgo/internal/service/agent"
)

// assertNoNUL fails the test unless body is valid JSON with no encoded NUL escape.
func assertNoNUL(t *testing.T, body []byte) {
	t.Helper()
	if len(body) == 0 {
		t.Fatal("server captured no request body")
	}
	if !json.Valid(body) {
		t.Fatalf("request body is not valid JSON: %q", body)
	}
	if strings.Contains(string(body), "\\u0000") {
		t.Fatalf("request body still contains an encoded NUL escape: %q", body)
	}
}

func mockSysInfo() *shared.SystemInfo {
	return &shared.SystemInfo{
		Hostname:   "test-host",
		MACAddress: "00:11:22:33:44:55",
		CPU: shared.CPUInfo{
			ModelName: "Intel(R) Core(TM) i7",
			Cores:     8,
			Usage:     12.5,
		},
		Memory: shared.MemoryInfo{
			Total: 16 * 1024 * 1024 * 1024,
			Used:  8 * 1024 * 1024 * 1024,
		},
		Disk: shared.DiskInfo{
			Total: 512 * 1024 * 1024 * 1024,
			Used:  128 * 1024 * 1024 * 1024,
			Free:  384 * 1024 * 1024 * 1024,
		},
		LocalUsers: []shared.UserWithGroup{
			{Username: "admin", Groups: []string{"sudo", "admin"}, UID: "1000", GID: "1000"},
			{Username: "testuser", Groups: []string{"users"}, UID: "1001", GID: "1001"},
		},
		SerialNumber:     "TEST-SERIAL-123",
		HardwareModel:    "TestModel",
		OSQueryVersion:   "5.0.0",
		BatteryCondition: shared.String("Good"),
		FQDN:             shared.String("test-host.example.com"),
		ChassisType:      shared.String("Desktop"),
		KernelVersion:    "5.15.0",
		RAMs:             shared.RAMInfo{},
		Disks:            []shared.DiskDevice{},
		FirmwareType:     "BIOS",
		FirmwareVendor:   "TestVendor",
		FirmwareVersion:  "1.0.0",
		TPMVersion:       "2.0",
		NetworkAdapters:  []shared.NetAdapter{},
		Peripherals:      []shared.PeripheralDevice{},
		Displays:         []shared.Display{},
		CPUInfoDetailed: shared.CPUInfoDetailed{
			Processor:          "Intel(R) Core(TM) i7",
			ClockSpeed:         "3000 MHz",
			NumberCores:        8,
			NumberLogicalCores: 16,
			ArchitectureType:   "x64",
			Manufacturer:       "Intel",
		},
		AudioDevices:  []shared.AudioDevice{},
		Printers:      []shared.Printer{},
		OSInformation: shared.OSInformation{},
	}
}

func TestNewAgentService(t *testing.T) {
	svc := agent.NewAgentService()
	if svc == nil {
		t.Fatal("NewAgentService() returned nil")
	}
}

func TestNewAgentService_IndependentInstances(t *testing.T) {
	svc1 := agent.NewAgentService()
	svc2 := agent.NewAgentService()
	if svc1 == nil || svc2 == nil {
		t.Fatal("NewAgentService() returned nil")
	}
	if svc1 == svc2 {
		t.Error("NewAgentService() should return independent instances, not a singleton")
	}
}

func TestUpdateAgentInfo(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	cfg := &config.Config{
		SupabaseURL: server.URL,
		AccessToken: "test-token",
		DeviceID:    "dev-1",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	agentSvc := agent.NewAgentService()
	if err := agentSvc.UpdateAgentInfo(ctx, cfg, mockSysInfo()); err != nil {
		t.Fatalf("UpdateAgentInfo failed against mock server: %v", err)
	}
	if hits == 0 {
		t.Error("expected UpdateAgentInfo to call the Supabase endpoint")
	}
}

func TestUpdateAgentInfo_StripsNUL(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	cfg := &config.Config{SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}

	// Inject NUL bytes into collected inventory fields; they must not reach the wire.
	sysInfo := mockSysInfo()
	sysInfo.Hostname = "host\x00name"
	sysInfo.SerialNumber = "SER\x00IAL"
	sysInfo.KernelVersion = "5.15\x000"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := agent.NewAgentService().UpdateAgentInfo(ctx, cfg, sysInfo); err != nil {
		t.Fatalf("UpdateAgentInfo: %v", err)
	}
	assertNoNUL(t, body)
}

func TestUpdateAgentInfo_CancelledContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := &config.Config{SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := agent.NewAgentService().UpdateAgentInfo(ctx, cfg, mockSysInfo()); err == nil {
		t.Error("expected error with cancelled context, got nil")
	}
}

// TestUpdateAgentInfo_SendsCapabilities is the golden check for contract v1
// §6: the inventory payload carries exactly the capabilities this build has
// on this device (script_pwsh_v1 depends on pwsh being installed).
func TestUpdateAgentInfo_SendsCapabilities(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	cfg := &config.Config{SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}
	if err := agent.NewAgentService().UpdateAgentInfo(context.Background(), cfg, mockSysInfo()); err != nil {
		t.Fatalf("UpdateAgentInfo: %v", err)
	}
	caps, _ := json.Marshal(constants.Capabilities())
	want := `"capabilities":` + string(caps)
	if !strings.Contains(string(body), want) {
		t.Errorf("request body lacks %s: %s", want, body)
	}
}

// TestAgentUpdatePayload_EmptyCapabilitiesSent: an empty list is sent as []
// so the backend can tell it from an old agent that sends nothing.
func TestAgentUpdatePayload_EmptyCapabilitiesSent(t *testing.T) {
	b, err := json.Marshal(agent.AgentUpdatePayload{Capabilities: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"capabilities":[]`) {
		t.Errorf("payload = %s, want \"capabilities\":[]", b)
	}
}

// TestUpdateAgentInfo_PowerTelemetry: power_telemetry is sent when the
// scheduler filled it in and left out otherwise (#198).
func TestUpdateAgentInfo_PowerTelemetry(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	cfg := &config.Config{SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}

	sysInfo := mockSysInfo()
	if err := agent.NewAgentService().UpdateAgentInfo(context.Background(), cfg, sysInfo); err != nil {
		t.Fatalf("UpdateAgentInfo: %v", err)
	}
	if strings.Contains(string(body), "power_telemetry") {
		t.Errorf("power_telemetry must be omitted when nil: %s", body)
	}

	sysInfo.PowerTelemetry = &shared.PowerTelemetry{
		WindowStart: "2026-10-15T09:00:00Z", WindowEnd: "2026-10-15T10:00:00Z",
		Samples: 12, SampleIntervalSeconds: 300, CPUUsageAvgPercent: 7.4,
	}
	if err := agent.NewAgentService().UpdateAgentInfo(context.Background(), cfg, sysInfo); err != nil {
		t.Fatalf("UpdateAgentInfo: %v", err)
	}
	want := `"power_telemetry":{"window_start":"2026-10-15T09:00:00Z","window_end":"2026-10-15T10:00:00Z","samples":12,"sample_interval_seconds":300,"cpu_usage_avg_percent":7.4}`
	if !strings.Contains(string(body), want) {
		t.Errorf("request body lacks %s: %s", want, body)
	}
}

// TestUpdateAgentInfo_BuildFlavor: every payload says which build sent it
// (#547), so the console can tell a read-only agent apart.
func TestUpdateAgentInfo_BuildFlavor(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	cfg := &config.Config{SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}
	if err := agent.NewAgentService().UpdateAgentInfo(context.Background(), cfg, mockSysInfo()); err != nil {
		t.Fatalf("UpdateAgentInfo: %v", err)
	}
	if want := `"build_flavor":"` + buildflavor.Flavor + `"`; !strings.Contains(string(body), want) {
		t.Errorf("request body lacks %s: %s", want, body)
	}
	want := `"build_features":[]`
	if !buildflavor.ReadOnly {
		want = `"build_features":["scripts","device_actions","dlp_enforcement","yara","notify_user","mdm_enroll"]`
	}
	if !strings.Contains(string(body), want) {
		t.Errorf("request body lacks %s: %s", want, body)
	}
}

// TestUpdateAgentInfo_SendsUserIdentity: the #223 keys sit at the top level
// of the payload, next to local_users.
func TestUpdateAgentInfo_SendsUserIdentity(t *testing.T) {
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	info := mockSysInfo()
	info.UserIdentity = shared.UserIdentity{
		AdminMembers:     []shared.LocalAdminMember{{Name: `CONTOSO\Domain Admins`, Source: "domain", PrincipalClass: "group"}},
		SignedInUsers:    []shared.SignedInUser{{Username: "alice", Session: "console"}},
		LastSignedInUser: "alice",
		Join:             &shared.IdentityJoin{Type: "domain", Domain: "CONTOSO"},
	}
	cfg := &config.Config{SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}
	if err := agent.NewAgentService().UpdateAgentInfo(context.Background(), cfg, info); err != nil {
		t.Fatalf("UpdateAgentInfo: %v", err)
	}
	var req struct {
		Payload map[string]json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"local_admin_members": `[{"name":"CONTOSO\\Domain Admins","source":"domain","principal_class":"group"}]`,
		"signed_in_users":     `[{"username":"alice","session":"console"}]`,
		"last_signed_in_user": `"alice"`,
		"identity_join":       `{"type":"domain","domain":"CONTOSO"}`,
		"hardware_model":      `"TestModel"`,
	} {
		if got := string(req.Payload[key]); got != want {
			t.Errorf("payload[%s] = %s, want %s", key, got, want)
		}
	}
}
