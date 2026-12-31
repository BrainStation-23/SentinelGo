package services

import (
	"errors"
	"strings"
	"testing"
)

// stubCollectCmd replaces the enumeration commands; run gets the command line.
func stubCollectCmd(t *testing.T, run func(cmdline string) (string, error)) {
	t.Helper()
	orig := runCollectCmd
	runCollectCmd = func(name string, args ...string) ([]byte, error) {
		out, err := run(strings.Join(append([]string{name}, args...), " "))
		return []byte(out), err
	}
	t.Cleanup(func() { runCollectCmd = orig })
}

var errCmd = errors.New("exit status 1")

// A failed listing gives no list at all, never an empty or all-stopped one:
// callers then send nothing and the server keeps the last list (#734).
func TestGetServiceList_FailingCommand(t *testing.T) {
	stubCollectCmd(t, func(string) (string, error) { return "", errCmd })
	if got := NewServicesService().GetServiceList(); got != nil {
		t.Errorf("GetServiceList() = %v, want nil", got)
	}
}

func TestNewServicesService_SettersApply(t *testing.T) {
	svc := NewServicesService()
	svc.SetSupabaseURL("https://example.supabase.co")

	if svc.supabaseURL != "https://example.supabase.co" {
		t.Errorf("supabaseURL = %q, want %q", svc.supabaseURL, "https://example.supabase.co")
	}
	if svc.client == nil {
		t.Error("client = nil, want a configured http.Client")
	}
}
