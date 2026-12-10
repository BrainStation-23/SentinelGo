package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrUntrusted means a secret file in the config directory is there, but
// someone other than SYSTEM or an administrator owns it or may write it
// (Windows; ReadSecretFile).
var ErrUntrusted = errors.New("not written by the agent or an administrator")

// WriteSecretFile replaces path with data, atomically, as a file only the
// agent can read: created under a new random name in path's directory,
// admin-only from the moment it exists (CreateAdminOnly on Windows, 0600
// with O_EXCL elsewhere), then renamed over path.
//
// Writing to a fixed "<name>.tmp" and securing it afterwards lets a
// standard user who created that file first, and kept it open, rewrite
// what is saved after the agent secured it: Windows checks access when a
// handle is opened, not on each write (#623 review).
func WriteSecretFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	var f *os.File
	for attempt := 0; ; attempt++ {
		var err error
		f, err = createSecret(filepath.Join(dir, "."+filepath.Base(path)+"-"+randomSuffix()+".tmp"))
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || attempt == 4 {
			return err
		}
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("saving %s: %w", path, err)
	}
	return nil
}

// ReadSecretFile reads at most limit bytes of path. On Windows it reads
// the file only when SYSTEM, the Administrators group, TrustedInstaller,
// the running account or an administrator's account owns it and no one
// else may write it (winsec.CheckAdminOnly), checked on
// the handle it then reads; any other file is ErrUntrusted. A standard
// user can create C:\SentinelGo before the agent is installed and leave
// files in it that keep their owner after the installer resets the
// folder's access list. On Linux and macOS the config directory is under
// /opt/sentinelgo, which only root can create.
func ReadSecretFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a fixed file in the agent's config directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := checkSecret(f); err != nil {
		return nil, fmt.Errorf("%s: %w: %v", path, ErrUntrusted, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}

func randomSuffix() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err)) // never fails on supported platforms
	}
	return hex.EncodeToString(b)
}
