package agentuninstall

import (
	"errors"
	"os"
	"os/exec"

	"sentinelgo/internal/binpath"
)

// pkgInstalled reports whether the pkg's receipt is on the device. A var so
// tests can stub it.
var pkgInstalled = func() bool {
	// #nosec G204 -- fixed tool and package identifier
	return exec.Command(binpath.Resolve("pkgutil"), "--pkg-info", MacOSPkgIdentifier).Run() == nil
}

// Detect finds how the agent was installed: on macOS the pkg (it has a
// receipt) or install.sh (only the LaunchDaemon).
func Detect() (Install, error) {
	if pkgInstalled() {
		return Install{Method: MethodMacOSPkg}, nil
	}
	if _, err := os.Stat(LaunchdPlistPath); err == nil {
		return Install{Method: MethodLaunchd}, nil
	}
	return Install{}, errors.New("can't tell how the agent was installed: no pkg receipt and no " + LaunchdPlistPath)
}
