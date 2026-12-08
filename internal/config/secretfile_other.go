//go:build !windows

package config

import "os"

func createSecret(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a new file in the agent's config directory
}

// checkSecret accepts every file: only root can create the config
// directory on Linux and macOS.
func checkSecret(*os.File) error { return nil }
