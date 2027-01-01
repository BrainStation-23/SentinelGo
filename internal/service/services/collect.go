package services

import (
	"context"
	"net/http"
	"os/exec"
	"time"

	"sentinelgo/internal/binpath"
	"sentinelgo/internal/httpx"
	"sentinelgo/internal/models"
)

// collectCmdTimeout bounds every external enumeration command so a hung tool
// does not block the services-collect scheduler goroutine indefinitely.
const collectCmdTimeout = 30 * time.Second

// runCollectCmd runs an enumeration command under collectCmdTimeout and
// returns its stdout, also when it fails. A variable so tests can stub it.
var runCollectCmd = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), collectCmdTimeout)
	defer cancel()
	// #nosec G204 - binpath.Resolve returns a fixed, verified absolute path or the literal name; not attacker input
	return exec.CommandContext(ctx, binpath.Resolve(name), args...).Output()
}

// ServicesService collects running OS services on the current platform.
type ServicesService struct {
	client      *http.Client
	supabaseURL string
}

// NewServicesService returns a new ServicesService.
func NewServicesService() *ServicesService {
	return &ServicesService{
		client: httpx.NewClient(30 * time.Second),
	}
}

// SetSupabaseURL sets the Supabase project URL used for RPC calls.
func (s *ServicesService) SetSupabaseURL(url string) { s.supabaseURL = url }

// GetServiceList returns the list of OS services for the current platform, nil
// when they couldn't be read: callers then send nothing and the server keeps
// the last list.
func (s *ServicesService) GetServiceList() []models.ServiceInfo {
	return s.platformServices()
}
