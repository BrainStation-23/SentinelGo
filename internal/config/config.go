package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// Duration is a wrapper around time.Duration for JSON marshaling
type Duration time.Duration

// UnmarshalJSON implements json.Unmarshaler for Duration, supporting both string ("5m") and numeric formats.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch value := v.(type) {
	case float64:
		*d = Duration(time.Duration(value))
		return nil
	case string:
		tmp, err := time.ParseDuration(value)
		if err != nil {
			return err
		}
		*d = Duration(tmp)
		return nil
	default:
		return fmt.Errorf("invalid duration")
	}
}

// MarshalJSON implements json.Marshaler for Duration, encoding as a duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// Platform-specific config paths
const (
	// Windows: ProgramData folder for system-wide configuration
	WindowsConfigPath = `C:\SentinelGo\.sentinelgo\config.json`
	// Linux: /etc/opt for system-wide configuration
	LinuxConfigPath = `/opt/sentinelgo/.sentinelgo/config.json`
	// macOS: /Library/Application Support for system-wide configuration
	MacConfigPath = `/opt/sentinelgo/.sentinelgo/config.json`
)

// GetDefaultConfigPath returns the platform-specific default config path
func GetDefaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return WindowsConfigPath
	case "linux":
		return LinuxConfigPath
	case "darwin":
		return MacConfigPath
	default:
		// Fallback to home directory for unsupported platforms
		home, err := os.UserHomeDir()
		if err != nil {
			return "/opt/sentinelgo/.sentinelgo/config.json"
		}
		return filepath.Join(home, ".sentinelgo", "config.json")
	}
}

// Version is injected at build time via -ldflags "-X sentinelgo/internal/config.Version=...".
// It MUST have no initializer here: the linker's -X can only set a string variable
// that is uninitialized (or set to a constant). The env/default fallback is applied
// in init() below, so a value is always present even for plain `go build`.
var Version string

func init() {
	if Version == "" {
		Version = "dev"
	}
}

type Config struct {
	Path                    string   `json:"-"`               // Path to the config file
	UpdateInterval          Duration `json:"update_interval"` // Software sync interval (supports both "5m0s" and numeric formats)
	CurrentVersion          string   `json:"current_version"`
	DeviceID                string   `json:"device_id"`                  // persistent unique identifier
	AutoUpdate              bool     `json:"auto_update"`                // Enable automatic updates
	AutoUpdateInterval      Duration `json:"auto_update_interval"`       // How often to check for a new release (default 1h)
	AgentInfoUpdateInterval Duration `json:"agent_info_update_interval"` // How often to push inventory to Supabase (default 1h)
	TaskPollingInterval     Duration `json:"task_polling_interval"`      // Task polling interval (supports both "5m0s" and numeric formats)
	TaskCheckInterval       Duration `json:"task_check_interval"`        // How often to ask whether a task is queued, and poll at once if so (default 1m; off when >= task_polling_interval)
	EnableTaskPolling       bool     `json:"enable_task_polling"`        // Enable task polling service
	TaskExecutionInterval   Duration `json:"task_execution_interval"`    // Task execution interval (supports both "5m0s" and numeric formats)
	TaskDBPath              string   `json:"task_db_path"`               // Override task database path (for testing)
	// Supabase configuration
	SupabaseURL  string `json:"supabase_url"`  // Supabase project URL
	SupabaseKey  string `json:"supabase_key"`  // Supabase anon/public API key (for apikey header)
	AgentSecret  string `json:"agent_secret"`  // Agent secret for authentication
	AgentID      string `json:"agent_id"`      // Custom agent UUID field (maps to agent_uuid database column)
	AccessToken  string `json:"access_token"`  // JWT access token from Supabase
	RefreshToken string `json:"refresh_token"` // JWT refresh token from Supabase
	// Log collection configuration
	LogStorageEnabled bool     `json:"log_storage_enabled"` // Enable/disable log storage
	LogFlushInterval  Duration `json:"log_flush_interval"`  // Log collection/upload interval (supports both "5m0s" and numeric formats)
	// Service configuration
	SoftwareSyncEnabled    bool     `json:"software_sync_enabled"`    // Enable software synchronization
	AuditLogsEnabled       bool     `json:"audit_logs_enabled"`       // Enable audit logs service
	EdgeFunctionURL        string   `json:"edge_function_url"`        // Edge Function URL for software data
	ServicesSyncEnabled    bool     `json:"services_sync_enabled"`    // Enable OS services collection
	ServicesUpdateInterval Duration `json:"services_update_interval"` // How often to collect OS services (default 5m)
	// DLPEnabled is the device-local DLP kill switch. false turns DLP off on this
	// device whatever the server-side policy says (for troubleshooting).
	DLPEnabled bool `json:"dlp_enabled"`
	// YARAEnabled is the device-local threat hunting (YARA) kill switch
	// (#416). false keeps scans and scan workers off on this device whatever
	// the server's bundle says; the agent reports state disabled.
	YARAEnabled bool `json:"yara_enabled"`
	// AdminPasswordRotationEnabled is the device-local kill switch for local
	// admin password rotation (#361, Windows). false stops rotations whatever
	// the server's policy says; the agent reports state disabled.
	AdminPasswordRotationEnabled bool `json:"admin_password_rotation_enabled"`
	// MDMHost is this deployment's MDM hostname, e.g. "mdm.example.com".
	// The inventory compares it with the MDM a device is enrolled in, to tell
	// our MDM from another one. Empty until the backend provides it.
	MDMHost string `json:"mdm_host,omitempty"`
	// EnrolledVia is where first-boot enrollment found its token (#612):
	// properties (MSI properties or `sentinelgo enroll`), managed_prefs
	// (macOS MDM), policy (the Windows policy registry key, #613), tag (the
	// MSI's signature tag), file_name (the downloaded package's name) or
	// code_entry (typed into the MSI's dialog, #613). Empty for an agent installed with its own
	// config.json. Informational: nothing reads it back.
	EnrolledVia string `json:"enrolled_via,omitempty"`
	// ConsoleURL is the console the agent enrolled from when its token named
	// one (a tag or file name, #612); supabase_url came from the console's
	// discovery document.
	ConsoleURL string `json:"console_url,omitempty"`
	// ConsoleOrg is the organization a broker attested for ConsoleURL when
	// the token came from a self-service download or a typed code (#632).
	// Informational, like EnrolledVia.
	ConsoleOrg string `json:"console_org,omitempty"`

	// ServerConfig is the agent-settings block last applied from the server
	// (#466, sentinel-ops#902). Read it through the getters
	// (GetTaskPollingInterval, GetAuditLogsEnabled, Effective, ...), never
	// directly: it changes at runtime under serverMu.
	ServerConfig *ServerConfig `json:"server_config,omitempty"`

	// tokenMu guards concurrent token writes (SetTokens) and serialises
	// SaveAtomic. Token refresh runs in its own goroutine while heartbeat,
	// software-sync, and upload tasks read the tokens; without this they race,
	// and two concurrent SaveAtomic calls could collide on the temp file and
	// persist a torn config. Unexported, so it is ignored by JSON (un)marshal.
	tokenMu sync.Mutex
	// serverMu guards ServerConfig. Writers hold tokenMu first (SaveAtomic
	// marshals ServerConfig under tokenMu), then serverMu.
	serverMu sync.RWMutex
}

// SetTokens atomically replaces the access and refresh tokens in memory.
func (c *Config) SetTokens(accessToken, refreshToken string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.AccessToken = accessToken
	c.RefreshToken = refreshToken
}

// GetAccessToken returns the current access token under lock. Use this from
// concurrent task goroutines rather than reading the field directly.
func (c *Config) GetAccessToken() string {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	return c.AccessToken
}

// GetRefreshToken returns the current refresh token under lock.
func (c *Config) GetRefreshToken() string {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	return c.RefreshToken
}

// GetSoftwareInfoUpdateInterval returns the software sync interval (default
// 5m). A server-set software_sync_interval takes precedence (#466).
func (c *Config) GetSoftwareInfoUpdateInterval() time.Duration {
	return c.Effective().SoftwareSyncInterval
}

// GetAutoUpdateInterval returns how often to check for a new release.
func (c *Config) GetAutoUpdateInterval() time.Duration {
	if time.Duration(c.AutoUpdateInterval) == 0 {
		return 1 * time.Hour
	}
	return time.Duration(c.AutoUpdateInterval)
}

// GetAgentInfoUpdateInterval returns how often to push inventory to Supabase.
func (c *Config) GetAgentInfoUpdateInterval() time.Duration {
	if time.Duration(c.AgentInfoUpdateInterval) == 0 {
		return 5 * time.Minute
	}
	return time.Duration(c.AgentInfoUpdateInterval)
}

// GetLogStorageEnabled returns whether log storage is enabled
func (c *Config) GetLogStorageEnabled() bool {
	return c.LogStorageEnabled
}

// GetAuditLogsEnabled returns whether the audit logs service should run
// (#466): the local audit_logs_enabled and the server's switch must both be
// on. A local false is a kill switch the server cannot turn back on.
func (c *Config) GetAuditLogsEnabled() bool {
	return c.Effective().AuditLogsEnabled
}

// GetLogFlushInterval returns the log collection/upload interval (default
// 5m). A server-set log_flush_interval takes precedence (#466).
func (c *Config) GetLogFlushInterval() time.Duration {
	return c.Effective().LogFlushInterval
}

// GetServicesUpdateInterval returns how often OS services are collected
// (default 5m). A server-set services_sync_interval takes precedence (#466).
func (c *Config) GetServicesUpdateInterval() time.Duration {
	return c.Effective().ServicesSyncInterval
}

// GetTaskPollingInterval returns the task polling interval (default 5m). A
// server-set task_polling_interval takes precedence (#466).
func (c *Config) GetTaskPollingInterval() time.Duration {
	return c.Effective().TaskPollingInterval
}

// GetTaskCheckInterval returns how often the agent asks the server whether a
// task is queued (agent_has_pending_tasks) between full task polls. 0 means
// the default, 1 minute; a value at or above the task polling interval turns
// the check off.
func (c *Config) GetTaskCheckInterval() time.Duration {
	if time.Duration(c.TaskCheckInterval) <= 0 {
		return time.Minute
	}
	return time.Duration(c.TaskCheckInterval)
}

// Load reads the configuration from the given path. If path is empty, the platform-specific default is used.
func Load(path string) (*Config, error) {
	cfg := &Config{
		Path:                    path,
		UpdateInterval:          Duration(5 * time.Minute), // Default software sync interval
		CurrentVersion:          Version,                   // Use injected version
		AutoUpdate:              true,                      // Enabled by default; updates fetched from Supabase Storage via get_latest_agent_release RPC
		AutoUpdateInterval:      Duration(1 * time.Hour),
		AgentInfoUpdateInterval: Duration(5 * time.Minute),
		TaskPollingInterval:     Duration(5 * time.Minute),
		EnableTaskPolling:       true, // Enabled by default; a task needs a valid provenance, and a command a person started needs the device side's consent (#581, docs/command-consent.md)
		// Supabase configuration — SupabaseURL has no default; it must be set in config.json.
		AgentSecret: "",
		// Log collection configuration
		LogStorageEnabled:      true,                      // Enable log storage by default
		LogFlushInterval:       Duration(5 * time.Minute), // Default to 5 minute collection interval
		SoftwareSyncEnabled:    true,                      // Enable software sync by default
		AuditLogsEnabled:       true,                      // Enable audit logs by default
		ServicesSyncEnabled:    true,                      // Enable services collection by default
		ServicesUpdateInterval: Duration(5 * time.Minute), // Default services collection interval
		DLPEnabled:             true,                      // DLP stays off until the server sends an enabled policy
		YARAEnabled:            true,                      // scans stay off until the server sends an enabled bundle
		// rotations stay off until the server sends an enabled policy
		AdminPasswordRotationEnabled: true,
	}

	if path == "" {
		// Use platform-specific fixed config path
		cfg.Path = GetDefaultConfigPath()
		// Ensure config directory exists
		configDir := filepath.Dir(cfg.Path)
		if err := os.MkdirAll(configDir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create config directory: %v", err)
		}
		// Harden the directory holding the agent's secrets (SYSTEM/Admins-only
		// DACL on Windows; 0700 on Unix). Best-effort: log-and-continue so a
		// permissions failure doesn't prevent the agent from starting.
		if err := secureDir(configDir); err != nil {
			log.Printf("warning: failed to secure config directory %s: %v", configDir, err)
		}
	}

	// Validate and sanitize config path to prevent path traversal
	if cfg.Path != "" {
		// Clean the path to resolve any .. or . components
		cleanPath := filepath.Clean(cfg.Path)
		// Ensure the path is absolute
		if !filepath.IsAbs(cleanPath) {
			absPath, err := filepath.Abs(cleanPath)
			if err != nil {
				return nil, fmt.Errorf("failed to resolve absolute path: %w", err)
			}
			cleanPath = absPath
		}
		cfg.Path = cleanPath
	}

	if _, err := os.Stat(cfg.Path); err == nil {
		data, err := os.ReadFile(cfg.Path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}

	// Reconcile the reported version with the version actually running. The
	// compiled-in Version (injected via -ldflags) is the authoritative source of
	// truth for what binary is executing; the persisted current_version can drift
	// (e.g. if a self-update swap failed after the version was written). Asserting
	// the real version here means a failed update is detected and retried on the
	// next check instead of the agent silently reporting a version it isn't
	// running. See internal/updater.CheckAndApply.
	cfg.CurrentVersion = Version

	// Ensure DeviceID exists
	if cfg.DeviceID == "" {
		cfg.DeviceID = generateDeviceID()
	}

	// Ensure AgentID exists
	if cfg.AgentID == "" {
		cfg.AgentID = generateDeviceID()
	}

	return cfg, nil
}

func generateDeviceID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// Fallback to timestamp if random fails
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Save persists the current configuration to disk at the configured path.
func (c *Config) Save() error {
	dir := filepath.Dir(c.Path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}

	// Validate config before saving
	if err := c.validateConfig(); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}

	// #nosec G117 - Config includes AccessToken for persistence, saved with secure permissions
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}

	// Save with secure permissions (0600 for sensitive config)
	return os.WriteFile(c.Path, data, 0600)
}

// SaveAtomic saves config atomically to prevent corruption. It serialises with
// token writes and uses a unique temp file per call so concurrent saves cannot
// collide on a fixed ".tmp" path and persist a torn/interleaved config.
func (c *Config) SaveAtomic() error {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()

	dir := filepath.Dir(c.Path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}

	// Validate config before saving
	if err := c.validateConfig(); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}

	// #nosec G117 - Config includes AccessToken for persistence, saved with secure permissions
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}

	// Unique temp file in the same directory (so the rename stays on one device).
	tmp, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return err
	}
	tempPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		if removeErr := os.Remove(tempPath); removeErr != nil && !os.IsNotExist(removeErr) {
			log.Printf("failed to remove temp file %s: %v", tempPath, removeErr)
		}
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	// Restrict to owner read/write (effective on Unix; Windows ACLs are applied
	// to the final file via secureConfigFile below).
	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tempPath)
		return err
	}

	// Atomic rename
	if err := os.Rename(tempPath, c.Path); err != nil {
		if removeErr := os.Remove(tempPath); removeErr != nil {
			log.Printf("failed to remove temp file %s: %v", tempPath, removeErr)
		}
		return err
	}

	// Harden on-disk permissions for the secrets file (no-op on Unix where the
	// 0600 mode already applies; sets an explicit DACL on Windows).
	if err := secureConfigFile(c.Path); err != nil {
		log.Printf("warning: failed to secure config file permissions: %v", err)
	}

	return nil
}

// validateConfig performs comprehensive validation
func (c *Config) validateConfig() error {
	if c.SupabaseURL == "" {
		return fmt.Errorf("supabase_url is required")
	}

	if c.SupabaseKey == "" {
		return fmt.Errorf("supabase_key is required")
	}

	if c.DeviceID == "" {
		return fmt.Errorf("device_id is required")
	}

	// Validate URL format — only https is permitted to protect credentials in
	// transit. The sole exception is loopback addresses (127.0.0.1, ::1,
	// localhost), which never leave the machine and are used by in-process test
	// servers (httptest.NewServer). This keeps the production enforcement intact
	// while letting the test suite run without a TLS terminator.
	u, _ := url.Parse(c.SupabaseURL)
	if u != nil && u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return fmt.Errorf("supabase_url must use https, not http (plaintext connections are not allowed)")
	}
	if !isValidURL(c.SupabaseURL) {
		return fmt.Errorf("supabase_url is not a valid URL")
	}

	// Validate intervals
	if c.GetSoftwareInfoUpdateInterval() <= 0 {
		return fmt.Errorf("update_interval must be positive")
	}

	if c.GetLogFlushInterval() <= 0 {
		return fmt.Errorf("log_flush_interval must be positive")
	}

	if c.GetTaskPollingInterval() <= 0 {
		return fmt.Errorf("task_polling_interval must be positive")
	}

	return nil
}

// isValidURL validates that s is a parseable https URL with a host.
// Only https is accepted; http is intentionally rejected to prevent cleartext
// transmission of credentials and sensitive payloads.
func isValidURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	// Accept https for all hosts (production), and http for loopback-only
	// (in-process test servers — httptest.NewServer always binds to loopback).
	if u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && isLoopback(u.Hostname())
}

// isLoopback returns true when host is a loopback address (127.x.x.x, ::1) or
// the name "localhost". Only loopback http traffic is allowed in validateConfig;
// all other http URLs are rejected to prevent cleartext credential transmission.
func isLoopback(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	// Handle the full 127.0.0.0/8 range (127.x.x.x).
	if len(host) > 4 && host[:4] == "127." {
		return true
	}
	return false
}

// ValidateConfiguration performs comprehensive validation
func (c *Config) ValidateConfiguration() error {
	return c.validateConfig()
}

// SecureConfigFile sets secure permissions on config file
func (c *Config) SecureConfigFile() error {
	// Set file permissions to 0600 (read/write for owner only)
	return os.Chmod(c.Path, 0600)
}
