//go:build !linux && !darwin && !windows

package agentuninstall

// Detect: no uninstall method on this OS.
func Detect() (Install, error) { return Install{}, ErrUnsupported }
