package agentuninstall

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinelgo/internal/binpath"
)

// Runner does the plan's steps; its fields are replaced in tests.
type Runner struct {
	Exec          func(args []string) ([]byte, error)
	RemoveFile    func(path string) error
	RemoveAll     func(path string) error
	StopService   func() error
	DeleteService func() error
	Cleanup       func()
	Sleep         func(time.Duration)
	Logf          func(format string, args ...any)
}

// DefaultRunner runs the steps for real. cleanup is what `sentinelgo
// -uninstall` cleans up; it lives with the service code.
func DefaultRunner(cleanup func(), logf func(string, ...any)) Runner {
	return Runner{
		Exec: func(args []string) ([]byte, error) {
			tool := args[0]
			if !filepath.IsAbs(tool) && !strings.Contains(tool, `\`) {
				tool = binpath.Resolve(tool)
			}
			// #nosec G204 -- the plan's fixed tools and arguments
			return exec.Command(tool, args[1:]...).CombinedOutput()
		},
		RemoveFile: func(p string) error {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		},
		RemoveAll:     os.RemoveAll,
		StopService:   stopWindowsService,
		DeleteService: deleteWindowsService,
		Cleanup:       cleanup,
		Sleep:         time.Sleep,
		Logf:          logf,
	}
}

// RunOptions is what `agent-uninstall-run` was started with.
type RunOptions struct {
	Install    Install
	ExePath    string
	ConfigPath string
	Delay      time.Duration
	Token      string // MethodMSI; "" when protection is off
}

// Run waits Delay, then runs the plan. A failed critical step stops it, and
// the error says which; other failures are logged and the plan goes on, so
// as much of the agent as possible is removed.
func Run(o RunOptions, r Runner) error {
	e := Env{
		GOOS:        runtime.GOOS,
		ProductCode: o.Install.ProductCode,
		HasToken:    o.Token != "",
		ExePath:     o.ExePath,
		ConfigPath:  o.ConfigPath,
		SystemRoot:  os.Getenv("SystemRoot"),
		ProgramData: os.Getenv("ProgramData"),
	}
	return runPlan(o, e, r)
}

func runPlan(o RunOptions, e Env, r Runner) error {
	steps, err := BuildPlan(o.Install.Method, e)
	if err != nil {
		return err
	}
	r.Logf("agent-uninstall: method %s, starting in %s; plan:\n%s", o.Install.Method, o.Delay, RenderPlan(steps))
	if o.Delay > 0 {
		r.Sleep(o.Delay)
	}
	var failed []string
	for _, s := range steps {
		r.Logf("agent-uninstall: %s", s)
		if err := runStep(s, o.Token, r); err != nil {
			r.Logf("agent-uninstall: %s failed: %v", s, err)
			if s.Critical {
				return fmt.Errorf("%s: %w; the rest of the plan was not run", s, err)
			}
			failed = append(failed, s.String())
		}
	}
	if len(failed) > 0 {
		r.Logf("agent-uninstall: done, %d step(s) failed", len(failed))
		return fmt.Errorf("%d step(s) failed: %s", len(failed), strings.Join(failed, "; "))
	}
	r.Logf("agent-uninstall: done")
	return nil
}

func runStep(s Step, token string, r Runner) error {
	switch s.Kind {
	case StepExec:
		out, err := r.Exec(withToken(s.Args, token))
		if err != nil {
			// The output of msiexec /qn is empty; other tools never see the
			// token. Mask it anyway.
			return fmt.Errorf("%w (%s)", err, mask(strings.TrimSpace(string(out)), token))
		}
		return nil
	case StepRemoveFile:
		return r.RemoveFile(s.Path)
	case StepRemoveAll:
		return r.RemoveAll(s.Path)
	case StepStopService:
		return r.StopService()
	case StepDeleteService:
		return r.DeleteService()
	case StepCleanup:
		if r.Cleanup != nil {
			r.Cleanup()
		}
		return nil
	}
	return fmt.Errorf("unknown step %d", s.Kind)
}

func mask(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "***")
}

// isTempCopy reports whether exe is a copy Spawn made.
func isTempCopy(exe string) bool {
	return strings.HasPrefix(filepath.Base(filepath.Dir(exe)), tempPrefix)
}

// RemoveSelf deletes the uninstaller's own temp copy (on Windows, at the
// next reboot).
func RemoveSelf() { removeSelf() }
