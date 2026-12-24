// Package enrollment is first-boot enrollment (#351): an agent installed from
// a generic package, with no config.json, registers itself with a single-use
// token and gets its own agent_id and agent_secret.
//
// The token comes from the device's management system: MDM managed
// preferences on macOS, the policy registry key on Windows (Intune or GPO,
// #613), /etc/sentinelgo/enrollment.json on Linux (#627), or
// enrollment.json next to config.json, which an installer can write (the
// Windows MSI and the Linux packages do, #358, #627). A package downloaded
// from the console carries a single-use code and the console's address in
// its signature tag or file name instead (#612); the API URL and key then
// come from the console's discovery document. The backend binds each token
// to one device, so a copied token is useless elsewhere.
//
// Precedence: MSI or package properties (enrollment.json written by
// `sentinelgo enroll -token`), then the platform's managed settings (macOS
// managed preferences, the Windows policy key, the Linux admin file), then the installer's tag, then its
// file name. A code typed into the MSI's dialog (#613) is used instead of
// the tag and file name, at their level.
//
// A self-service source (tag, file name, typed code) enrolls only with a
// console a broker attests (#632), and only after the signed-in user agrees
// to connect (#631). Admin channels need neither.
package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/seal"
	"sentinelgo/internal/supabase"
)

// FileName is the token file an installer can drop next to config.json.
const FileName = "enrollment.json"

// enrollFunction exchanges a token for agent credentials (contract v1,
// Compliance-OS#543; Windows MDM identity and mdm_host, Compliance-OS#555).
// It's public: the anon key gates it, the token authenticates the device.
//
// Request:  {token, serial, provisioning_udid, omadm_device_id, smbios_uuid,
//
//	machine_id, os, arch, build_flavor, build_features}
//
//	Every identity field is always sent, "" when unknown. provisioning_udid
//	is filled on macOS; omadm_device_id and smbios_uuid on Windows (#398),
//	where the backend's Windows MDM record has no serial. smbios_uuid is
//	there whether or not the PC is in an MDM. On Linux (#627) serial and
//	smbios_uuid come from DMI, and machine_id from /etc/machine-id
//	(HostIdentity); a VM can lack a serial or share a cloned UUID. Older
//	backends ignore machine_id.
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
	ViaAdminFile    = "admin_file"    // /etc/sentinelgo/enrollment.json on Linux (#627)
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
	// ConsoleOrg is the organization a broker attested for ConsoleURL
	// (#632); set by Resolve for a self-service source.
	ConsoleOrg string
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
	SMBIOSUUID       string // Windows and Linux
	// MachineID is Linux's /etc/machine-id as an ID for this application
	// only (HostIdentity, #627); the machine ID itself is never sent.
	MachineID string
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
	var ignored error
	if cfg.Path != "" {
		path := tokenFilePath(cfg)
		src, err := readFile(path)
		switch {
		case err == nil && !src.fromInstaller():
			return src, nil
		case err == nil:
			fromFile = &src
		case errors.Is(err, ErrUntrustedFile):
			// Not the admin's: it mustn't block the platform's source.
			ignored = err
		case !errors.Is(err, os.ErrNotExist):
			// One that can't be decrypted (the OS's key was lost or
			// reset: a re-image, a cloned image) or parsed mustn't
			// block it either, or the device could never enroll from
			// the policy key, managed preferences or the admin file
			// (#623 review).
			log.Printf("enrollment: ignoring %s: %v", path, err)
			ignored = err
		}
	}
	src, err := findPlatformSource()
	if errors.Is(err, ErrNoToken) {
		if fromFile != nil {
			return *fromFile, nil
		}
		if ignored != nil {
			return Source{}, ignored
		}
	}
	return src, err
}

// ErrUntrustedFile means enrollment.json is there but someone other than
// SYSTEM or an administrator could have written it (Windows), so it is
// ignored: it could name any server. See config.ReadSecretFile.
var ErrUntrustedFile = config.ErrUntrusted

// maxTokenFile caps enrollment.json; it is a few hundred bytes.
const maxTokenFile = 64 << 10

// findPlatformSource is platformSource; a var so tests can stand in for
// another platform's managed settings.
var findPlatformSource = platformSource

func tokenFilePath(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Path), FileName)
}

func readFile(path string) (Source, error) {
	blob, err := config.ReadSecretFile(path, maxTokenFile)
	if err != nil {
		return Source{}, err
	}
	// Sealed since #636; a plaintext file an older installer saved is
	// still read, and nothing rewrites it before the agent deletes it.
	b, err := seal.Open(blob)
	if err != nil && !errors.Is(err, seal.ErrNotSealed) {
		return Source{}, fmt.Errorf("%s: %w", path, err)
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

// ParseTokenFile parses a token file an administrator wrote: the Linux
// admin file, or one an install script passes to `sentinelgo enroll
// -from-file` (#639). It is enrollment.json's JSON: the token, and either
// the API URL and key or the console to discover them from. enrolled_via
// isn't a setting and unknown fields are refused, so a typo fails instead
// of being ignored. A file without a token is ErrNoToken. The source is
// an admin's (via), so a console it names needs no broker attestation.
func ParseTokenFile(b []byte, via, origin string) (Source, error) {
	var f tokenFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Source{}, fmt.Errorf("%s: %w", origin, err)
	}
	if dec.More() {
		return Source{}, fmt.Errorf("%s: more than one JSON value", origin)
	}
	if f.Via != "" {
		return Source{}, fmt.Errorf("%s: enrolled_via isn't a setting", origin)
	}
	if strings.TrimSpace(f.Token) == "" {
		return Source{}, ErrNoToken
	}
	return validate(Source{Token: f.Token, ServerURL: f.ServerURL, AnonKey: f.AnonKey, ConsoleURL: f.ConsoleURL,
		Via: via, Origin: origin})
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
		id.Serial, id.ProvisioningUDID, id.OMADMDeviceID, id.SMBIOSUUID, id.MachineID,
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
	body := map[string]any{
		"token":             src.Token,
		"serial":            id.Serial,
		"provisioning_udid": id.ProvisioningUDID,
		"omadm_device_id":   id.OMADMDeviceID,
		"smbios_uuid":       id.SMBIOSUUID,
		"machine_id":        id.MachineID,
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
	cfg.EnrolledVia, cfg.ConsoleURL, cfg.ConsoleOrg = src.Via, src.ConsoleURL, src.ConsoleOrg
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

// networkTimeout bounds each network step of Enroll: the console's
// discovery document, then the token exchange. The user's answer to the
// first-connect question (#631) isn't a network step and has its own bound.
const networkTimeout = time.Minute

// Enroll finds a token and, if there is one, exchanges it and saves the
// result. ErrNoToken means there's nothing to do yet. A token that names a
// console gets the API URL and key from its discovery document first; a
// console that can't be reached is retried like an outage.
//
// A self-service source (an installer's file name or tag, a typed code)
// is used only once the signed-in user agrees, through confirm (#631),
// after the broker has verified its console. ErrNotConfirmed means no
// answer yet; ErrDeclined means they said no, and the code was deleted.
func Enroll(ctx context.Context, cfg *config.Config, id Identity, confirm Confirm) error {
	src, err := Find(cfg)
	if err != nil {
		return err
	}
	resolveCtx, cancel := context.WithTimeout(ctx, networkTimeout)
	src, err = Resolve(resolveCtx, src)
	cancel()
	if err != nil {
		return err
	}
	key := requestKey(src, id)
	if wasRejected(key) {
		return fmt.Errorf("the token from %s was already refused; waiting for a new one: %w", src.Origin, ErrRejected)
	}
	if err := confirmSource(ctx, src, key, confirm); err != nil {
		return err
	}
	exchangeCtx, cancel := context.WithTimeout(ctx, networkTimeout)
	defer cancel()
	creds, err := Exchange(exchangeCtx, src, id)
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
// The token comes with the API URL and key, or with the console whose
// discovery document supplies them (consoleURL, the Linux packages, #627).
func WriteToken(cfg *config.Config, token, serverURL, anonKey, consoleURL string) (string, error) {
	return writeSource(cfg, Source{Token: token, ServerURL: serverURL, AnonKey: anonKey, ConsoleURL: consoleURL,
		Via: ViaProperties, Origin: "the enrollment token"})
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
	// Admin-only from the moment it exists, under a new name: a
	// "enrollment.json.tmp" a standard user left open before the install
	// isn't reused (#623 review).
	// Sealed by the OS (#636): the token enrolls a device until it is used.
	sealed, err := seal.Seal(b)
	if err != nil {
		return "", err
	}
	path := tokenFilePath(cfg)
	if err := config.WriteSecretFile(path, sealed); err != nil {
		return "", err
	}
	return path, nil
}
