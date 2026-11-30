package agentuninstall

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// startDetached starts bin with args so it outlives the service: no console,
// its own process group, and out of the service's job when the job allows
// it (as the update watchdog does, internal/updater/health_windows.go). Not
// a scheduled task: its definition would keep the token on disk.
func startDetached(bin string, args []string, o SpawnOptions) error {
	start := func(flags uint32) error {
		// #nosec G204 -- our own binary copy and fixed arguments
		cmd := exec.Command(bin, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
		if o.tokenOnStdin() {
			r, err := tokenPipe(o.Token)
			if err != nil {
				return err
			}
			defer func() { _ = r.Close() }()
			cmd.Stdin = r
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	base := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	if err := start(base | windows.CREATE_BREAKAWAY_FROM_JOB); err == nil {
		return nil
	}
	if err := start(base); err != nil {
		return fmt.Errorf("could not start the uninstaller: %w", err)
	}
	return nil
}

// removeSelf schedules the uninstaller's temp copy for deletion at the next
// reboot: a running .exe can't be deleted on Windows.
func removeSelf() {
	exe, err := os.Executable()
	if err != nil || !isTempCopy(exe) {
		return
	}
	for _, p := range []string{exe, filepath.Dir(exe)} {
		if q, err := windows.UTF16PtrFromString(p); err == nil {
			_ = windows.MoveFileEx(q, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
}
