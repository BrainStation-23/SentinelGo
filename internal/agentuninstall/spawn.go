package agentuninstall

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// RunCommand is the hidden subcommand the detached uninstaller runs.
const RunCommand = "agent-uninstall-run"

// StartDelay is how long the uninstaller waits before it stops the service,
// so the task's result and agent_report_uninstall go out first (§5).
const StartDelay = 20 * time.Second

// tempPrefix names the folder the binary is copied to.
const tempPrefix = "sentinelgo-uninstall-"

// SpawnOptions is what the detached uninstaller needs.
type SpawnOptions struct {
	Install    Install
	Token      string // passed on stdin, MethodMSI only; never on a command line
	ExePath    string // the installed binary
	ConfigPath string
	Delay      time.Duration
}

// tokenOnStdin reports whether the uninstaller gets the token.
func (o SpawnOptions) tokenOnStdin() bool {
	return o.Install.Method == MethodMSI && o.Token != ""
}

// RunArgs are the uninstaller's arguments after the binary. They never
// hold the token.
func RunArgs(o SpawnOptions) []string {
	args := []string{RunCommand,
		"-method", string(o.Install.Method),
		"-exe", o.ExePath,
		"-config", o.ConfigPath,
		"-delay", o.Delay.String()}
	if o.Install.ProductCode != "" {
		args = append(args, "-product-code", o.Install.ProductCode)
	}
	if o.tokenOnStdin() {
		args = append(args, "-token-stdin")
	}
	return args
}

// startDetachedFn is startDetached; replaced in tests.
var startDetachedFn = startDetached

// Spawn copies the binary to a new temp folder (so the agent's folder can be
// removed) and starts the copy detached, so stopping the service doesn't
// stop it.
func Spawn(o SpawnOptions) error {
	if !o.Install.Method.Valid() {
		return fmt.Errorf("unknown uninstall method %q", o.Install.Method)
	}
	copyPath, err := copySelf()
	if err != nil {
		return fmt.Errorf("copy the agent binary: %w", err)
	}
	if err := startDetachedFn(copyPath, RunArgs(o), o); err != nil {
		_ = os.RemoveAll(filepath.Dir(copyPath))
		return err
	}
	return nil
}

// copySelf copies the running binary into a new temp folder.
func copySelf() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", tempPrefix+strconv.FormatInt(time.Now().Unix(), 10)+"-")
	if err != nil {
		return "", err
	}
	name := "sentinelgo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(dir, name)
	if err := copyFile(exe, dst); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dst, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- our own executable
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G302 G304 -- a new file in our own temp folder; must be executable
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// tokenPipe returns the read end of a pipe holding token, for the child's
// stdin. The write end is closed: the child reads the token and EOF.
func tokenPipe(token string) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, token); err != nil {
		_ = r.Close()
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}
