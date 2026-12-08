package enrollment

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/winsec"
)

// readTokenFile reads enrollment.json only when SYSTEM or the
// Administrators group owns it and no one else can write it (#623
// review). Standard users can create folders under C:\, so the config
// folder, and a token file in it naming the user's own server, can be
// there before the MSI installs the agent; the MSI resets the folder's
// access list, but a file the user made stays theirs. Linux's admin file
// is checked the same way (readAdminFile). An untrusted file is
// ErrUntrustedFile.
func readTokenFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the fixed token file in the config directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := winsec.CheckAdminOnly(windows.Handle(f.Fd())); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUntrustedFile, path, err)
	}
	return io.ReadAll(io.LimitReader(f, maxTokenFile))
}

// secureTokenFile makes the token file admin-only, owned by the
// Administrators group, as readTokenFile requires.
func secureTokenFile(path string) error { return winsec.SecureAdminOnly(path) }
