// Package enrollment is first-boot enrollment (#351): an agent installed from
// a generic package, with no config.json, registers itself with a single-use
// token and gets its own agent_id and agent_secret.
//
// The token comes from the device's management system: MDM managed
// preferences on macOS, the policy registry key on Windows (Intune or GPO,
// #613), or enrollment.json next to config.json, which an installer can
// write (the Windows MSI does, #358). A package downloaded
// from the console carries a single-use code and the console's address in
// its signature tag or file name instead (#612); the API URL and key then
// come from the console's discovery document. The backend binds each token
// to one device, so a copied token is useless elsewhere.
//
// Precedence: MSI properties (enrollment.json written by `sentinelgo
// enroll -token`), then the platform's managed settings (macOS managed
// preferences, the Windows policy key), then the installer's tag, then its
// file name. A code typed into the MSI's dialog (#613) is used instead of
// the tag and file name, at their level.
package enrollment

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/supabase"
)

// FileName is the token file an installer can drop next to config.json.
const FileName = "enrollment.json"

// enrollFunction exchanges a token for agent credentials (contract v1,
// Compliance-OS#543; Windows MDM identity and mdm_host, Compliance-OS#555).
// It's public: the anon key gates it, the token authenticates the device.
//
// Request:  {token, serial, provisioning_udid, omadm_device_id, smbios_uuid, os, arch,
//
//	build_flavor, build_features}
//
//	Every identity field is always sent, "" when unknown. provisioning_udid
//	is filled on macOS; omadm_device_id and smbios_uuid on Windows (#398),
//	where the backend's Windows MDM record has no serial. smbios_uuid is
//	there whether or not the PC is in an MDM.
//
//	build_flavor and build_features are the build (#547), as in the info
//	payload, so the backend can refuse a token issued for another build
//	(third-party deployment, Compliance-OS#1082). Older backends ignore them.
//
// Response: {agent_id, agent_secret, mdm_host?}
//
//	mdm_host is optional: older backends don't send it, and then the
//	config's value is left as it is.
const enrollFunction = "agent-enroll"

// ErrNoToken means no enrollment token is available yet.
var ErrNoToken = errors.New("no enrollment token found")

// Where a token came from, saved as config.json's enrolled_via (#612).
const (
	ViaProperties   = "properties"    // MSI properties / `sentinelgo enroll -token`
	ViaManagedPrefs = "managed_prefs" // macOS MDM managed preferences
	ViaPolicy       = "policy"        // the Windows policy registry key (#613)
	ViaTag          = "tag"           // the MSI's signature tag
	ViaFileName     = "file_name"     // the downloaded package's file name
	ViaCodeEntry    = "code_entry"    // typed into the MSI's code dialog (#613)
)

// Source is where an enrollment token came from and what to do with it.
type Source struct {
	Token     string
	ServerURL string // the API (Supabase) URL; "" until discovered from ConsoleURL
	AnonKey   string
	// ConsoleURL is the console that issued the token, when the source
	// named one instead of the API URL and key (a tag or file name). Its
	// discovery document supplies them (Resolve).
	ConsoleURL string
	Via        string // one of the Via constants
	Origin     string // where it was found, for logs
	// file is the token file to delete once used; "" for managed preferences.
	file string
}

// fromInstaller reports whether s came from an installer's tag or file
// name, or a code typed into the installer: the lowest precedence, below
// every admin-set source.
func (s Source) fromInstaller() bool {
	return s.Via == ViaTag || s.Via == ViaFileName || s.Via == ViaCodeEntry
}

// Identity is what the backend checks the token against.
type Identity struct {
	Serial           string
	ProvisioningUDID string // macOS
	OMADMDeviceID    string // Windows: the OMA-DM DeviceID of the MDM enrollment
	SMBIOSUUID       string // Windows
}

// Credentials is the backend's answer to a token exchange.
type Credentials struct {
	AgentID     string
	AgentSecret string
	// MDMHost is the deployment's MDM hostname; "" when the backend didn't
	// send one (or sent something that isn't a hostname).
	MDMHost string
}

// Needed reports whether the agent has no usable configuration: no API URL
// at all. An install from a per-agent package or zip always has one, so it
// never enrolls.
func Needed(cfg *config.Config) bool {
	return cfg != nil && strings.TrimSpace(cfg.SupabaseURL) == ""
}

// Find returns the first available token: the token file in the config
// directory, then the platform's managed settings. A token file written
// from an installer's tag or file name comes last: managed settings, set by
// an admin, win over it.
func Find(cfg *config.Config) (Source, error) {
	var fromFile *Source
	if cfg.Path != "" {
		src, err := readFile(tokenFilePath(cfg))
		switch {
		case err == nil && !src.fromInstaller():
			return src, nil
		case err == nil:
			fromFile = &src
		case !errors.Is(err, os.ErrNotExist):
			return Source{}, err
		}
	}
	src, err := findPlatformSource()
	if fromFile != nil && errors.Is(err, ErrNoToken) {
		return *fromFile, nil
	}
	return src, err
}

// findPlatformSource is platformSource; a var so tests can stand in for
// another platform's managed settings.
var findPlatformSource = platformSource

func tokenFilePath(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Path), FileName)
}

func readFile(path string) (Source, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed file in the root/SYSTEM-only config directory
	if err != nil {
		return Source{}, err
	}
	var f tokenFile
	if err := json.Unmarshal(b, &f); err != nil {
		return Source{}, fmt.Errorf("%s: %w", path, err)
	}
	via := f.Via
	switch via {
	case "":
		via = ViaProperties // written before enrolled_via existed
	case ViaProperties, ViaTag, ViaFileName, ViaCodeEntry:
	default:
		return Source{}, fmt.Errorf("%s: unknown enrolled_via %q", path, f.Via)
	}
	return validate(Source{Token: f.Token, ServerURL: f.ServerURL, AnonKey: f.AnonKey, ConsoleURL: f.ConsoleURL,
		Via: via, Origin: path, file: path})
}

// tokenFile is enrollment.json.
type tokenFile struct {
	Token      string `json:"enrollment_token"`
	ServerURL  string `json:"server_url,omitempty"`
	AnonKey    string `json:"anon_key,omitempty"`
	ConsoleURL string `json:"console_url,omitempty"`
	Via        string `json:"enrolled_via,omitempty"`
}

// validate checks a token source: a token, and either the API URL (https)
// and key, or a console (https) to discover them from.
func validate(s Source) (Source, error) {
	s.Token, s.ServerURL, s.AnonKey = strings.TrimSpace(s.Token), strings.TrimSpace(s.ServerURL), strings.TrimSpace(s.AnonKey)
	s.ConsoleURL = strings.TrimSpace(s.ConsoleURL)
	if s.ConsoleURL != "" {
		console, err := normalizeConsoleURL(s.ConsoleURL)
		if err != nil {
			return Source{}, fmt.Errorf("%s: %w", s.Origin, err)
		}
		s.ConsoleURL = console
		if s.Token == "" {
			return Source{}, fmt.Errorf("%s: an enrollment code is required", s.Origin)
		}
		// The console's discovery document supplies the API; a source that
		// also names one would have it silently win over the console.
		if s.ServerURL != "" || s.AnonKey != "" {
			return Source{}, fmt.Errorf("%s: set either the console URL or the server URL and API key, not both", s.Origin)
		}
		return s, nil
	}
	if s.Token == "" || s.ServerURL == "" || s.AnonKey == "" {
		return Source{}, fmt.Errorf("%s: enrollment token, server URL and API key are all required", s.Origin)
	}
	u, err := url.Parse(s.ServerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Source{}, fmt.Errorf("%s: server URL must be https", s.Origin)
	}
	s.ServerURL = strings.TrimSuffix(s.ServerURL, "/")
	return s, nil
}

// ErrRejected means the backend refused the token (expired, used, or bound
// to another device) or the request (400). Retrying the same token won't
// help; a new one will.
var ErrRejected = errors.New("the enrollment token was rejected")

// ErrUnsupportedPlatform means this OS has no token enrollment: the backend
// issues enrollment tokens for macOS and Windows only, and refuses a Linux
// device (Compliance-OS#1131). A Linux agent is installed with its own
// config.json instead. No request is made, and retrying won't help (#563).
var ErrUnsupportedPlatform = errors.New("token enrollment isn't supported on this platform; install with a per-device config.json")

// goos is runtime.GOOS; a var so tests can check other platforms.
var goos = runtime.GOOS

// tokenEnrollmentSupported reports whether the backend enrolls this OS with
// a token.
func tokenEnrollmentSupported() bool { return goos != "linux" }

// Supported reports whether this OS has token enrollment. `sentinelgo
// enroll` checks it before saving a token that would never be used.
func Supported() bool { return tokenEnrollmentSupported() }

// rejected is the fingerprint of the last request the backend refused for
// good (ErrRejected). The same request gets the same answer, so Enroll
// doesn't send it again; a new token, server or device identity is a new
// request and is tried (#563).
var rejected struct {
	sync.Mutex
	key [sha256.Size]byte
	set bool
}

// requestKey fingerprints everything that makes up an exchange request. The
// token is only hashed, never kept.
func requestKey(src Source, id Identity) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.Join([]string{
		src.ServerURL, src.AnonKey, src.Token,
		id.Serial, id.ProvisioningUDID, id.OMADMDeviceID, id.SMBIOSUUID,
	}, "\x00")))
}

func wasRejected(key [sha256.Size]byte) bool {
	rejected.Lock()
	defer rejected.Unlock()
	return rejected.set && rejected.key == key
}

func setRejected(key [sha256.Size]byte) {
	rejected.Lock()
	defer rejected.Unlock()
	rejected.key, rejected.set = key, true
}

// httpClient is the client for the exchange; nil means the supabase
// package's default. A var for tests.
var httpClient *http.Client

// Exchange trades the token for this device's agent credentials.
func Exchange(ctx context.Context, src Source, id Identity) (Credentials, error) {
	return exchangeWith(ctx, src, id, httpClient)
}

func exchangeWith(ctx context.Context, src Source, id Identity, hc *http.Client) (Credentials, error) {
	if !tokenEnrollmentSupported() {
		return Credentials{}, ErrUnsupportedPlatform
	}
	body := map[string]any{
		"token":             src.Token,
		"serial":            id.Serial,
		"provisioning_udid": id.ProvisioningUDID,
		"omadm_device_id":   id.OMADMDeviceID,
		"smbios_uuid":       id.SMBIOSUUID,
		"os":                runtime.GOOS,
		"arch":              runtime.GOARCH,
		"build_flavor":      buildflavor.Flavor,
		"build_features":    buildflavor.Features(),
	}
	var resp struct {
		AgentID     string `json:"agent_id"`
		AgentSecret string `json:"agent_secret"`
		MDMHost     string `json:"mdm_host"`
	}
	var opts []supabase.Option
	if hc != nil {
		opts = append(opts, supabase.WithHTTPClient(hc))
	}
	c := supabase.New(src.ServerURL, src.AnonKey, func() string { return "" }, opts...)
	if err := c.InvokeFunction(ctx, enrollFunction, body, &resp); err != nil {
		// agent-enroll refuses a token with 401 (invalid, used, expired) or
		// 403 (another device, a disallowed build), and a request it won't
		// take (an unsupported OS, a malformed token) with 400: sending it
		// again gets the same answer. It never answers 404, so a 404 is a
		// function that isn't deployed (yet) and is retried like an outage.
		if supabase.IsUnauthorized(err) || supabase.IsForbidden(err) ||
			supabase.StatusCode(err) == http.StatusBadRequest {
			return Credentials{}, fmt.Errorf("%w: %v", ErrRejected, err)
		}
		return Credentials{}, err
	}
	if resp.AgentID == "" || resp.AgentSecret == "" {
		return Credentials{}, errors.New("the server's answer has no agent credentials")
	}
	return Credentials{AgentID: resp.AgentID, AgentSecret: resp.AgentSecret, MDMHost: mdmHost(resp.MDMHost)}, nil
}

// mdmHost returns h when it's a bare hostname (optionally with a port), as
// config's mdm_host expects ("mdm.example.com"), and "" otherwise. A bad
// value is dropped rather than failing the enrollment: the agent works
// without it, and an admin can still set it in config.json.
func mdmHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	u, err := url.Parse("https://" + h)
	if err != nil || u.Host != h || u.User != nil || u.Hostname() == "" {
		return ""
	}
	return h
}

// Apply writes the credentials to cfg, saves config.json and deletes the
// used token file. mdm_host is saved only when the backend sent one and the
// config has none: an admin's value wins. enrolled_via and console_url
// record where the token came from (#612). The secret is never logged.
func Apply(cfg *config.Config, src Source, creds Credentials) error {
	cfg.SupabaseURL, cfg.SupabaseKey = src.ServerURL, src.AnonKey
	cfg.AgentID, cfg.AgentSecret = creds.AgentID, creds.AgentSecret
	cfg.EnrolledVia, cfg.ConsoleURL = src.Via, src.ConsoleURL
	if creds.MDMHost != "" && strings.TrimSpace(cfg.MDMHost) == "" {
		cfg.MDMHost = creds.MDMHost
	}
	if err := cfg.SaveAtomic(); err != nil {
		return fmt.Errorf("saving config.json: %w", err)
	}
	if src.file != "" {
		if err := os.Remove(src.file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("enrolled, but the used token file wasn't removed: %w", err)
		}
	}
	return nil
}

// Enroll finds a token and, if there is one, exchanges it and saves the
// result. ErrNoToken means there's nothing to do yet. A token that names a
// console gets the API URL and key from its discovery document first; a
// console that can't be reached is retried like an outage.
func Enroll(ctx context.Context, cfg *config.Config, id Identity) error {
	src, err := Find(cfg)
	if err != nil {
		return err
	}
	if !tokenEnrollmentSupported() {
		return fmt.Errorf("found a token in %s: %w", src.Origin, ErrUnsupportedPlatform)
	}
	if src, err = Resolve(ctx, src); err != nil {
		return err
	}
	key := requestKey(src, id)
	if wasRejected(key) {
		return fmt.Errorf("the token from %s was already refused; waiting for a new one: %w", src.Origin, ErrRejected)
	}
	creds, err := Exchange(ctx, src, id)
	if err != nil {
		if errors.Is(err, ErrRejected) {
			setRejected(key)
		}
		return fmt.Errorf("enrolling with the token from %s: %w", src.Origin, err)
	}
	return Apply(cfg, src, creds)
}

// WriteToken saves a token where Find looks for it: enrollment.json in the
// config directory, readable by SYSTEM/root only. Installers call it through
// `sentinelgo enroll` (e.g. the generic MSI's custom action, #358). The file
// is written to a temp name and renamed, so the agent never reads half of it.
func WriteToken(cfg *config.Config, token, serverURL, anonKey string) (string, error) {
	return writeSource(cfg, Source{Token: token, ServerURL: serverURL, AnonKey: anonKey, Via: ViaProperties, Origin: "the enrollment token"})
}

// ErrAdminSourceExists means a token file from MSI properties is already
// there, which an installer's tag or file name must not replace.
var ErrAdminSourceExists = errors.New("a token from the installer's properties is already saved")

// WriteInstallerSource saves a code read from an installer's tag or file
// name (FromInstaller) where Find looks for it. It never replaces a token
// file saved from properties (ErrAdminSourceExists); managed preferences
// win over it at Find.
func WriteInstallerSource(cfg *config.Config, src Source) (string, error) {
	if !src.fromInstaller() {
		return "", fmt.Errorf("%s isn't an installer source", src.Origin)
	}
	if cfg.Path != "" {
		existing, err := readFile(tokenFilePath(cfg))
		if err == nil && !existing.fromInstaller() {
			return "", ErrAdminSourceExists
		}
	}
	return writeSource(cfg, src)
}

func writeSource(cfg *config.Config, src Source) (string, error) {
	if cfg.Path == "" {
		return "", errors.New("no config path")
	}
	src, err := validate(src)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(tokenFile{Token: src.Token, ServerURL: src.ServerURL, AnonKey: src.AnonKey, ConsoleURL: src.ConsoleURL, Via: src.Via})
	if err != nil {
		return "", err
	}
	path := tokenFilePath(cfg)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "", err
	}
	if err := config.SecureFile(tmp); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("securing the token file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return path, nil
}
