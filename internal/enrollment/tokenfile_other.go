//go:build !windows

package enrollment

import (
	"io"
	"os"

	"sentinelgo/internal/config"
)

// readTokenFile reads enrollment.json. On Linux and macOS the config
// directory is under /opt/sentinelgo, which only root can create, so a
// user can't put a file there before the install.
func readTokenFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the fixed token file in the root-only config directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxTokenFile))
}

// secureTokenFile makes the token file readable by root only.
func secureTokenFile(path string) error { return config.SecureFile(path) }
