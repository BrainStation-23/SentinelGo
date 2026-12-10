//go:build linux || darwin

package seal

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// cmdTimeout bounds one call to the OS tool.
const cmdTimeout = 30 * time.Second

// runCmd runs name with args, feeding stdin, and returns its stdout. Secrets
// only ever travel on stdin and stdout, never on the command line, where
// any user could read them (ps). A var so tests can stand in for the tool.
var runCmd = func(stdin []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- a fixed system tool with fixed arguments
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", name, args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// isRoot is a var so tests can run the root-only path.
var isRoot = func() bool { return os.Geteuid() == 0 }

// firstExisting returns the first of paths that exists: the tool is looked
// up at fixed paths, not on PATH, which a service shouldn't trust.
var firstExisting = func(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
