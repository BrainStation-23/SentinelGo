//go:build !windows

package agentuninstall

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"sentinelgo/internal/binpath"
)

// startDetached starts bin with args outside the service. On Linux it runs
// as a transient systemd unit, since systemd kills every process in the
// agent's cgroup when the service stops. On macOS it starts in its own
// session, outside the process group launchd kills with the job. (As the
// update watchdog does, internal/updater/health_unix.go.)
func startDetached(bin string, args []string, o SpawnOptions) error {
	if runtime.GOOS == "linux" {
		run, ok := binpath.Lookup("systemd-run")
		if !ok {
			return fmt.Errorf("could not start the uninstaller: no systemd-run")
		}
		unit := filepath.Base(filepath.Dir(bin)) // sentinelgo-uninstall-…
		full := append([]string{"--unit=" + unit, "--collect", "--quiet", "--", bin}, args...)
		// #nosec G204 -- fixed tool, our own binary copy and fixed arguments
		if out, err := exec.Command(run, full...).CombinedOutput(); err != nil {
			return fmt.Errorf("could not start the uninstaller: systemd-run: %w (%s)", err, out)
		}
		return nil
	}
	// #nosec G204 -- our own binary copy and fixed arguments
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if o.tokenOnStdin() {
		r, err := tokenPipe(o.Token)
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		cmd.Stdin = r
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not start the uninstaller: %w", err)
	}
	return cmd.Process.Release()
}

// removeSelf deletes the uninstaller's temp copy (a running binary can be
// unlinked on Unix).
func removeSelf() {
	if exe, err := os.Executable(); err == nil && isTempCopy(exe) {
		_ = os.RemoveAll(filepath.Dir(exe))
	}
}
