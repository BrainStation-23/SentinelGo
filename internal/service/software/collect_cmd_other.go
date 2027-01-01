//go:build !darwin

package software

import (
	"context"
	"os/exec"

	"sentinelgo/internal/binpath"
)

// runCollectCmd runs an enumeration command under collectCmdTimeout, so a hung
// tool errors out instead of blocking the sync goroutine. A variable so tests
// can stub the commands; macOS has its own (collect_darwin.go).
var runCollectCmd = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), collectCmdTimeout)
	defer cancel()
	// #nosec G204 - binpath.Resolve returns a fixed, verified absolute path or the literal name; not attacker input
	return exec.CommandContext(ctx, binpath.Resolve(name), args...).Output()
}
