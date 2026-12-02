// Package consent is the agent side of two-party command consent (#581,
// contract: "Agent contract v1" in Compliance-OS#1277).
//
// Every command a person starts needs two parties: one on the admin side and
// one on the device side. On a device with an interactive owner, the device
// side approves on the device. The agent shows the request, records the
// owner's click in a local store only the service can write, and refuses to
// run a request's task without a matching local "allow" entry and the
// 30-minute grace period after it. A forged approval row in the database
// therefore can't make the agent run anything.
//
// The mode (owner or custodian) is pinned on the device; the server can't
// change it. Local consent is enforced only where this OS can show the
// dialog (Enforced): until then the OS stays on the old-agent path and the
// owner approves in the portal.
package consent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinelgo/internal/atomicfile"
	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/consent/dialog"
	"sentinelgo/internal/winsec"
)

// Provenance says who started a task (§5). Every v1 task carries one of
// these; a task without a valid one is refused.
const (
	ProvenanceRequest      = "request"      // a person started it: needs local consent in owner mode
	ProvenancePolicy       = "policy"       // an automation policy
	ProvenanceRemediation  = "remediation"  // automatic remediation
	ProvenanceHousekeeping = "housekeeping" // the agent's own maintenance, e.g. sync-inventory
)

// ValidProvenance reports whether p is one of the four v1 values. A missing
// key, null and anything else are invalid (decision on #581: refuse as
// written, so the release that enforces this waits for a v1 console).
func ValidProvenance(p string) bool {
	switch p {
	case ProvenanceRequest, ProvenancePolicy, ProvenanceRemediation, ProvenanceHousekeeping:
		return true
	}
	return false
}

// Error codes reported in result.error_code through agent_update_task (§5).
const (
	ErrorCodeMissing  = "consent_missing"
	ErrorCodeMismatch = "consent_mismatch"
)

// MinGrace is the compiled-in floor of the grace period between the owner's
// click and the task running (§5). A smaller grace_minutes from the server
// is ignored, so editing it in the database can't skip the wait.
const MinGrace = 30 * time.Minute

// Grace is the wait after a click: graceMinutes from the server, but never
// less than MinGrace.
func Grace(graceMinutes int) time.Duration {
	if g := time.Duration(graceMinutes) * time.Minute; g > MinGrace {
		return g
	}
	return MinGrace
}

// SHA256Hex is the lowercase hex SHA-256 of b, the form of script_sha256
// and payload_sha256 (§2).
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SameHash compares two hex hashes. Both must be set: an empty hash never
// matches, so a missing value can't pass for a match.
func SameHash(a, b string) bool {
	return a != "" && b != "" && strings.EqualFold(a, b)
}

// Mode is who gives the device-side consent (§1, #581 item 6).
type Mode string

// Modes.
const (
	// ModeOwner: the device's owner approves on the device. The default.
	ModeOwner Mode = "owner"
	// ModeCustodian: the device has no interactive owner; its custodian
	// approves in the portal, and the agent trusts the server.
	ModeCustodian Mode = "custodian"
)

// ParseMode reads a mode name.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeOwner, ModeCustodian:
		return m, nil
	}
	return "", fmt.Errorf("unknown consent mode %q (want %s or %s)", s, ModeOwner, ModeCustodian)
}

// ModeFileName holds the pinned mode, next to config.json. Only root or
// SYSTEM can write it, and nothing the server sends changes it.
const ModeFileName = "consent_mode"

// ModePath is ModeFileName in the directory of the config file.
func ModePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), ModeFileName)
}

// LoadMode reads the pinned mode. A missing file is ModeOwner, the default.
// An unreadable or invalid file is ModeOwner too: the stricter mode, so a
// damaged file can never turn off the owner's consent.
func LoadMode(path string) Mode {
	data, err := os.ReadFile(path) // #nosec G304 - the agent's own file in its config directory
	if errors.Is(err, fs.ErrNotExist) {
		return ModeOwner
	}
	if err != nil {
		log.Printf("Consent: can't read %s, using %s mode: %v", filepath.Base(path), ModeOwner, err)
		return ModeOwner
	}
	m, err := ParseMode(string(data))
	if err != nil {
		log.Printf("Consent: %s: %v; using %s mode", filepath.Base(path), err, ModeOwner)
		return ModeOwner
	}
	return m
}

// SaveMode pins the mode on the device. Only the installer or
// `sentinelgo -consent-mode` (as root or Administrator) call it.
func SaveMode(path string, m Mode) error {
	if _, err := ParseMode(string(m)); err != nil {
		return err
	}
	// An installer may set the mode before the agent first ran: create the
	// config folder, locked down like the agent does.
	if err := ensureDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("save consent mode: %w", err)
	}
	if err := writeSecure(path, []byte(string(m)+"\n")); err != nil {
		return fmt.Errorf("save consent mode: %w", err)
	}
	return nil
}

// ensureDir creates dir (0700, SYSTEM and Administrators only on Windows)
// when it doesn't exist yet.
func ensureDir(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := winsec.SecurePath(dir); err != nil {
		log.Printf("Consent: could not restrict access to %s: %v", dir, err)
	}
	return nil
}

// writeSecure writes path atomically, readable and writable only by root
// (0600) or SYSTEM and Administrators (Windows), like config.json.
func writeSecure(path string, data []byte) error {
	if err := atomicfile.Write(path, data, 0o600); err != nil {
		return err
	}
	if err := winsec.SecurePath(path); err != nil {
		log.Printf("Consent: could not restrict access to %s: %v", path, err)
	}
	return nil
}

// PromptSupported reports whether this device can show the consent dialog in
// the owner's session (dialog.Available). Decided on #581: the agent
// advertises command_consent_v1 (constants.Capabilities, from the same
// check) and enforces local consent only where its dialog works: Windows,
// macOS, and Linux with zenity or kdialog installed (#587). Elsewhere the
// owner approves in the portal. The read-only build runs no commands a
// person starts, so it neither asks nor enforces.
func PromptSupported() bool { return buildflavor.Scripts && dialog.Available() }

// Enforced reports whether request tasks need a local allow entry: owner
// mode on an OS whose dialog works. In custodian mode the custodian approves
// in the portal and the agent trusts the server (§1).
func Enforced(m Mode) bool {
	return m == ModeOwner && PromptSupported()
}
