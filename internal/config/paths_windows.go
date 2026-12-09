//go:build windows

package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/emergencylog"
	"sentinelgo/internal/winsec"
)

// LegacyWindowsDir is where the agent kept its data before #636. Any user
// can create a folder at the root of C:, so files and open handles a user
// left there before the install could outlive the installer's access list.
var LegacyWindowsDir = `C:\SentinelGo\.sentinelgo`

func init() {
	WindowsConfigPath = filepath.Join(programFiles(), "SentinelGo", ".sentinelgo", "config.json")
}

// programFiles is %ProgramFiles%, where only administrators can create
// anything.
func programFiles() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil && p != "" {
		return p
	}
	return `C:\Program Files`
}

// mapLegacyPath maps the old data folder to the new one: a service an
// older MSI or install.bat registered still passes
// -config C:\SentinelGo\.sentinelgo\config.json, and a self-update doesn't
// change that. It reports whether c uses the default folder, the only one
// adoptLegacy migrates into.
func mapLegacyPath(c *Config) bool {
	newDir := filepath.Dir(WindowsConfigPath)
	dir := filepath.Dir(c.Path)
	if strings.EqualFold(dir, LegacyWindowsDir) {
		c.Path = filepath.Join(newDir, filepath.Base(c.Path))
		dir = newDir
	}
	if !strings.EqualFold(dir, newDir) {
		return false // a test, or a path an administrator chose
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		log.Printf("warning: creating %s: %v", newDir, err)
	} else if err := secureDir(newDir); err != nil {
		log.Printf("warning: securing %s: %v", newDir, err)
	}
	return true
}

// adoptLegacy returns the old data folder while it still holds an older
// install's data, after copying its files across (copyLegacy), so that its
// config.json is imported and it is retired once the agent is healthy.
//
// Any user can create C:\SentinelGo once the agent no longer keeps it (a
// fresh install, or after RetireImports removed it), and the updater
// trusts the files in the folder it returns (#623 review). So the folder
// is adopted only while the migration is due (c.LegacyRetired unset) and
// only if C:\SentinelGo and its .sentinelgo are plain folders, not links
// or junctions, that SYSTEM or an administrator owns and no one else may
// write: what an older installer made. When there is no old folder the
// migration is recorded as done, so one made later is never looked at.
func adoptLegacy(c *Config) string {
	if c.LegacyRetired {
		return ""
	}
	if _, err := os.Lstat(filepath.Dir(LegacyWindowsDir)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			c.LegacyRetired = true
		}
		return ""
	}
	if _, err := os.Lstat(LegacyWindowsDir); errors.Is(err, fs.ErrNotExist) {
		c.LegacyRetired = true // C:\SentinelGo without the data folder: not the agent's
		return ""
	}
	for _, d := range []string{filepath.Dir(LegacyWindowsDir), LegacyWindowsDir} {
		if err := winsec.CheckAdminOnlyDir(d); err != nil {
			// Not an older install's folder, or one a user could have
			// changed: nothing in it is used. Logged, not marked done,
			// so an administrator who fixes its owner still gets the
			// old install's data migrated.
			log.Printf("config: not migrating %s: %s: %v", LegacyWindowsDir, d, err)
			if ierr := emergencylog.Init(filepath.Dir(c.Path)); ierr == nil {
				emergencylog.Record("config", "ignored the old data folder %s: %s: %v", LegacyWindowsDir, d, err)
			}
			return ""
		}
	}
	newDir := filepath.Dir(WindowsConfigPath)
	copyLegacy(LegacyWindowsDir, newDir)
	return LegacyWindowsDir
}

// copyLegacy copies the old folder's files that the new one doesn't have
// yet, and only those an administrator or the agent wrote: a file a
// standard user made there before the install is left behind and logged.
// Links and junctions are skipped, so nothing outside the folder is read.
func copyLegacy(from, to string) {
	var skipped []string
	_ = filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(from, path)
		if rerr != nil || rel == "." {
			return nil
		}
		dst := filepath.Join(to, rel)
		switch {
		case d.IsDir():
			if err := os.MkdirAll(dst, 0o700); err != nil {
				log.Printf("config: migrating %s: %v", path, err)
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular() || !MigratesLegacyFile(d.Name()):
			return nil
		}
		if _, err := os.Lstat(dst); err == nil {
			return nil // already copied, and maybe changed since
		}
		if err := copyTrusted(path, dst); err != nil {
			if errors.Is(err, ErrUntrusted) {
				skipped = append(skipped, rel)
			} else {
				log.Printf("config: migrating %s: %v", path, err)
			}
		}
		return nil
	})
	if len(skipped) > 0 {
		if err := emergencylog.Init(to); err == nil {
			emergencylog.Record("config", "left %d file(s) in %s that weren't written by the agent or an administrator: %s",
				len(skipped), from, strings.Join(skipped, ", "))
		}
	}
}

// copyTrusted copies src to dst (new, admin-only) if src passes the
// owner and access check, checked on the handle it is read through.
func copyTrusted(src, dst string) (err error) {
	f, err := os.Open(src) // #nosec G304 -- a file of the agent's old data folder
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if cerr := winsec.CheckAdminOnly(windows.Handle(f.Fd())); cerr != nil {
		return fmt.Errorf("%w: %v", ErrUntrusted, cerr)
	}
	out, err := createSecret(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, f); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}
