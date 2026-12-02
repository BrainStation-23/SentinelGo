package agentuninstall

import (
	"errors"
	"fmt"
	"os"

	"sentinelgo/internal/binpath"
)

// Detect finds how the agent was installed: on Linux, a systemd unit.
func Detect() (Install, error) {
	if _, ok := binpath.Lookup("systemctl"); !ok {
		return Install{}, errors.New("can't tell how the agent was installed: no systemctl")
	}
	if _, err := os.Stat(LinuxUnitPath); err != nil {
		return Install{}, fmt.Errorf("can't tell how the agent was installed: %w", err)
	}
	return Install{Method: MethodSystemd}, nil
}
