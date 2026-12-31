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

	"sentinelgo/internal/seal"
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

// Platform-specific config paths. The data folder is the config path's
// directory; config.json itself is only an import (see StateFileName).
const (
	// Linux and macOS: /opt/sentinelgo, which only root can create.
	LinuxConfigPath = `/opt/sentinelgo/.sentinelgo/config.json`
	MacConfigPath   = `/opt/sentinelgo/.sentinelgo/config.json`
)

// WindowsConfigPath is %ProgramFiles%\SentinelGo\.sentinelgo\config.json
// (#636), set from the known folder on Windows. It used to be under
// C:\SentinelGo, which any user can create (LegacyWindowsDir).
var WindowsConfigPath = `C:\Program Files\SentinelGo\.sentinelgo\config.json`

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
	AgentInfoUpdateInterval Duration `json:"agent_info_update_interval"` // How often to push inventory to Supabase (default 5m)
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

	// UntrustedMovedTo is where Load moved a config.json someone other
	// than SYSTEM or an administrator wrote (Windows), so the service can
	// report it; empty otherwise.
	UntrustedMovedTo string `json:"-"`

	// ImportHash is the SHA-256 of the config.json last merged into the
	// state, so the same file isn't imported again and is deleted once
	// the state holds it (RetireImports).
	ImportHash string `json:"import_hash,omitempty"`

	// LegacyRetired records that the old Windows data folder
	// (C:\SentinelGo\.sentinelgo) has been migrated and removed, or that
	// there was none: from then on the agent never reads that folder, so
	// one a standard user creates later isn't taken for its own (#623
	// review). Unused on Linux and macOS.
	LegacyRetired bool `json:"legacy_retired,omitempty"`

	// legacyDir is the old Windows data folder until it is retired
	// (LegacyDir); legacyMu guards it.
	legacyMu  sync.Mutex
	legacyDir string

	// tokenMu guards concurrent token writes (SetTokens) and the snapshot
	// SaveAtomic takes. Token refresh runs in its own goroutine while
	// heartbeat, software-sync, and upload tasks read the tokens; without
	// this they race. Unexported, so it is ignored by JSON (un)marshal.
	tokenMu sync.Mutex
	// saveSeq numbers SaveAtomic's snapshots (under tokenMu). saveMu
	// serialises sealing and writing them, outside tokenMu: sealing can
	// start systemd-creds or security, which may take seconds, and every
	// RPC reads the tokens (#623 review). savedSeq is the snapshot on disk
	// (under saveMu), so an older one never replaces a newer one.
	saveSeq  uint64
	saveMu   sync.Mutex
	savedSeq uint64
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

// GetPackagesSyncInterval returns how often the package inventory is
// collected: the server's packages_sync_interval, or 6h (#721).
func (c *Config) GetPackagesSyncInterval() time.Duration {
	return c.Effective().PackagesSyncInterval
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

	if err := cfg.loadPersisted(); err != nil {
		return nil, err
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

// maxConfigFile caps config.json and agent.state, which are a few
// kilobytes.
const maxConfigFile = 16 << 20

// The state is a sealed blob: reading it must accept any blob Seal writes.
// A negative constant doesn't convert to uint, so this fails to compile
// if maxConfigFile drops below seal.MaxBlob.
const _ = uint(maxConfigFile - seal.MaxBlob)

func generateDeviceID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// Fallback to timestamp if random fails
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Save persists the current configuration to disk at the configured path,
// as SaveAtomic does.
func (c *Config) Save() error { return c.SaveAtomic() }

// SaveAtomic saves the state, sealed (StatePath), atomically to prevent
// corruption. The snapshot is taken under tokenMu, and sealed and written
// outside it, one save at a time, never replacing a newer snapshot; and
// WriteSecretFile uses a new temp file per call, created admin-only, so
// concurrent saves cannot persist a torn config and no one else can hold
// the file open while it is written.
func (c *Config) SaveAtomic() error {
	if c.Path == "" {
		return fmt.Errorf("no config path")
	}
	data, seq, err := c.snapshot()
	if err != nil {
		return err
	}

	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	if seq < c.savedSeq {
		return nil // a newer snapshot is already saved
	}
	dir := filepath.Dir(c.Path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	sealed, err := seal.Seal(data)
	if err != nil {
		return err
	}
	if err := WriteSecretFile(StatePath(c.Path), sealed); err != nil {
		return err
	}
	c.savedSeq = seq
	return nil
}

// snapshot validates and marshals the config under tokenMu, and numbers
// the result.
func (c *Config) snapshot() ([]byte, uint64, error) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if err := c.validateConfig(); err != nil {
		return nil, 0, fmt.Errorf("config validation failed: %w", err)
	}
	// #nosec G117 - Config includes AccessToken for persistence, sealed and admin-only
	data, err := json.Marshal(c)
	if err != nil {
		return nil, 0, err
	}
	c.saveSeq++
	return data, c.saveSeq, nil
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
