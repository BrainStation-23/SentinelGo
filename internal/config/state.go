package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinelgo/internal/emergencylog"
	"sentinelgo/internal/seal"
)

// StateFileName is the agent's persisted state (#636): its identity,
// credentials, backend and cached server settings, sealed by the OS
// (internal/seal) in the data directory, next to the config path. The
// agent writes it and nothing else does.
//
// config.json is only an import now: a file an installer or an
// administrator puts at the config path is read once (when it differs from
// the one last imported), merged over the state, and deleted once the
// agent has proved healthy (RetireImports).
const StateFileName = "agent.state"

// StatePath is the sealed state file for a config path.
func StatePath(cfgPath string) string { return filepath.Join(filepath.Dir(cfgPath), StateFileName) }

// loadPersisted fills c from the sealed state, then from an import.
func (c *Config) loadPersisted() error {
	inDefault := mapLegacyPath(c)

	stateHash, err := c.loadState()
	if err != nil {
		return err
	}
	// After the state: it records whether the old Windows folder is
	// already migrated, and then it is never read again.
	if inDefault {
		c.setLegacyDir(adoptLegacy(c))
	}
	retired := c.LegacyRetired

	in := c.importPath()
	data, err := ReadSecretFile(in, maxConfigFile)
	switch {
	case err == nil:
		if h := hashOf(data); h != stateHash {
			if err := json.Unmarshal(data, c); err != nil {
				return fmt.Errorf("parse config: %w", err)
			}
			c.ImportHash = h
			c.LegacyRetired = c.LegacyRetired || retired // the agent's record, not an import's
			log.Printf("config: imported %s; it is deleted once the agent is healthy", in)
		}
	case errors.Is(err, os.ErrNotExist):
	case errors.Is(err, ErrUntrusted):
		// A config.json a standard user made (before the install, in a
		// folder they created) could point the agent at their server. It
		// is moved aside, not deleted, so an administrator can look at it.
		// One the agent can't move stops it instead.
		moved := in + ".untrusted-" + time.Now().UTC().Format("20060102T150405Z")
		if rerr := os.Rename(in, moved); rerr != nil {
			return fmt.Errorf("refusing %w; moving it aside failed: %v", err, rerr)
		}
		// Recorded here, not by the caller: the MSI's enroll step loads
		// the config before the service does, and its output isn't kept.
		if ierr := emergencylog.Init(filepath.Dir(c.Path)); ierr != nil {
			log.Printf("warning: %v", ierr)
		}
		emergencylog.Record("config", "ignored %v; moved it to %s", err, moved)
		c.UntrustedMovedTo = moved
	default:
		return err
	}
	return nil
}

// loadState fills c from the sealed state and returns the hash of the
// import it was last merged with.
func (c *Config) loadState() (string, error) {
	path := StatePath(c.Path)
	blob, err := ReadSecretFile(path, maxConfigFile)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	plain, err := seal.Open(blob)
	if err != nil && !errors.Is(err, seal.ErrNotSealed) {
		return "", fmt.Errorf("%s can't be decrypted (%v); to start over, an administrator deletes it and enrolls the agent again", path, err)
	}
	if err := json.Unmarshal(plain, c); err != nil {
		return "", fmt.Errorf("parse %s: %w", path, err)
	}
	return c.ImportHash, nil
}

// storedImportHash reads the import hash of the state on disk.
func storedImportHash(cfgPath string) (string, error) {
	blob, err := ReadSecretFile(StatePath(cfgPath), maxConfigFile)
	if err != nil {
		return "", err
	}
	plain, err := seal.Open(blob)
	if err != nil && !errors.Is(err, seal.ErrNotSealed) {
		return "", err
	}
	var s struct {
		ImportHash string `json:"import_hash"`
	}
	if err := json.Unmarshal(plain, &s); err != nil {
		return "", err
	}
	return s.ImportHash, nil
}

// importPath is the config.json to import: the one at the config path,
// which an installer or administrator put there (install.bat writes only
// there, #623 review), else the old Windows folder's while the agent
// still migrates it.
func (c *Config) importPath() string {
	if _, err := os.Lstat(c.Path); err == nil {
		return c.Path
	}
	if legacy := c.LegacyDir(); legacy != "" {
		p := filepath.Join(legacy, filepath.Base(c.Path))
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return c.Path
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// LegacyDir is the old Windows data folder (C:\SentinelGo\.sentinelgo)
// while it still exists and the agent hasn't retired it; empty otherwise.
// The updater keeps its marker there until then, where the previous
// version's watchdog looks for it.
func (c *Config) LegacyDir() string {
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()
	return c.legacyDir
}

func (c *Config) setLegacyDir(d string) {
	c.legacyMu.Lock()
	c.legacyDir = d
	c.legacyMu.Unlock()
}

// RetireImports deletes what the state has replaced, once the agent is
// healthy (signed in, agent info accepted): an imported config.json whose
// content the saved state holds, and the old Windows data folder. Until
// then a rollback to the previous version still finds them. updatePending
// reports whether a self-update still waits for its confirmation in a
// folder: the import in that folder and the old Windows folder are kept
// until it is confirmed, since the watchdog's rollback restores a binary
// that reads config.json (#623 review). Safe to call repeatedly; it does
// nothing once there is nothing left.
func (c *Config) RetireImports(updatePending func(dir string) bool) error {
	saved, err := storedImportHash(c.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // nothing saved yet: keep the import
		}
		return fmt.Errorf("reading the saved state: %w", err)
	}
	var errs []error
	legacy := c.LegacyDir()
	pending := map[string]bool{}
	for _, in := range importCandidates(c.Path, legacy) {
		dir := filepath.Dir(in)
		p, seen := pending[dir]
		if !seen {
			p = updatePending(dir)
			pending[dir] = p
		}
		if p {
			continue
		}
		if err := removeImported(in, saved); err != nil {
			errs = append(errs, err)
		}
	}
	if legacy != "" && !pending[legacy] {
		if _, err := os.Stat(filepath.Join(legacy, filepath.Base(c.Path))); err == nil {
			// Not imported yet (it changed since): keep the folder.
			return errors.Join(errs...)
		}
		if err := os.RemoveAll(legacy); err != nil {
			errs = append(errs, fmt.Errorf("removing the old data folder %s: %w", legacy, err))
		} else {
			_ = os.Remove(filepath.Dir(legacy)) // C:\SentinelGo, when nothing else is in it
			c.setLegacyDir("")
			log.Printf("config: removed the old data folder %s", legacy)
			// Recorded, so a folder a user makes there later is never
			// taken for the agent's (adoptLegacy).
			c.tokenMu.Lock()
			c.LegacyRetired = true
			c.tokenMu.Unlock()
			if err := c.SaveAtomic(); err != nil {
				errs = append(errs, fmt.Errorf("recording that the old data folder is retired: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

func importCandidates(cfgPath, legacy string) []string {
	list := []string{cfgPath}
	if legacy != "" {
		list = append(list, filepath.Join(legacy, filepath.Base(cfgPath)))
	}
	return list
}

// removeImported deletes the import at path if the saved state holds it.
func removeImported(path, saved string) error {
	b, err := os.ReadFile(path) // #nosec G304 -- the agent's own config path
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if saved == "" || hashOf(b) != saved {
		return nil // changed since, or never saved: the next start imports it
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("deleting the imported %s: %w", path, err)
	}
	log.Printf("config: deleted %s, which the sealed state now holds", path)
	return nil
}

// MigratesLegacyFile reports whether the Windows migration copies a file of the old
// data folder: not config.json (imported from there instead), not the
// sealed state, and not the files of a running process (locks, temporary
// files, a self-update's marker and health files, which stay where the
// previous version's watchdog looks for them). The rollback record, which
// names the bad versions, moves.
func MigratesLegacyFile(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case lower == "config.json", lower == strings.ToLower(StateFileName):
		return false
	case strings.HasSuffix(lower, ".lock"), strings.HasSuffix(lower, ".tmp"), strings.Contains(lower, ".untrusted-"):
		return false
	case strings.HasPrefix(lower, "update_"):
		return lower == "update_rollback.json"
	}
	return true
}
