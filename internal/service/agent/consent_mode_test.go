package agent_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"sentinelgo/internal/config"
	"sentinelgo/internal/consent"
	"sentinelgo/internal/service/agent"
)

// consent_mode goes with capabilities (contract v1 §1, #581): owner by
// default, custodian only when pinned on the device.
func TestUpdateAgentInfo_SendsConsentMode(t *testing.T) {
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := &config.Config{Path: cfgPath, SupabaseURL: server.URL, AccessToken: "test-token", DeviceID: "dev-1"}
	send := func() {
		t.Helper()
		if err := agent.NewAgentService().UpdateAgentInfo(context.Background(), cfg, mockSysInfo()); err != nil {
			t.Fatalf("UpdateAgentInfo: %v", err)
		}
	}

	send()
	if !strings.Contains(body, `"consent_mode":"owner"`) {
		t.Errorf("default: body lacks consent_mode owner: %s", body)
	}
	if err := consent.SaveMode(consent.ModePath(cfgPath), consent.ModeCustodian); err != nil {
		t.Fatal(err)
	}
	send()
	if !strings.Contains(body, `"consent_mode":"custodian"`) {
		t.Errorf("pinned: body lacks consent_mode custodian: %s", body)
	}
}
