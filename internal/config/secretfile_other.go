//go:build !windows

package config

import "os"

func createSecret(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a new file in the agent's config directory
}

// checkSecret accepts every file: only root can create the config
// directory on Linux and macOS.
func checkSecret(*os.File) error { return nil }

// syncDir flushes dir's entries, so the rename that replaced a file in it
// survives a power loss: otherwise the old agent.state, with a refresh
// token the server has already rotated, could come back (#623 review).
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the agent's config directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
