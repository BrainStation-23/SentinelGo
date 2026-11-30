package cli

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	svcsub "sentinelgo/cmd/sentinelgo/service"
	"sentinelgo/internal/agentuninstall"
	"sentinelgo/internal/updater"
)

// AgentUninstallRunCommand is the hidden subcommand the agent-uninstall task
// starts detached, from a temp copy of the binary (#578).
const AgentUninstallRunCommand = agentuninstall.RunCommand

// maxTokenBytes caps what is read from stdin for the token.
const maxTokenBytes = 256

// Replaced in tests: where the uninstaller logs, and the uninstall itself.
var (
	agentUninstallLogPathFn = agentUninstallLogPath
	runAgentUninstallFn     = func(o agentuninstall.RunOptions, cleanup func()) error {
		return agentuninstall.Run(o, agentuninstall.DefaultRunner(cleanup, log.Printf))
	}
	removeUninstallerSelfFn = agentuninstall.RemoveSelf
)

// agentUninstallLogPath is where the detached uninstaller logs.
func agentUninstallLogPath() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "SentinelGo", "agent-uninstall.log")
	}
	return "/var/log/sentinelgo-uninstall.log"
}

// RunAgentUninstall runs `sentinelgo agent-uninstall-run -method M -exe P
// -config P [-product-code C] [-token-stdin] [-delay D]`. It never prints
// or logs the token.
func RunAgentUninstall(args []string, stdin io.Reader, stderr io.Writer) int {
	fs := flag.NewFlagSet(AgentUninstallRunCommand, flag.ContinueOnError)
	fs.SetOutput(stderr)
	method := fs.String("method", "", "how the agent was installed")
	exe := fs.String("exe", "", "the installed binary")
	cfgPath := fs.String("config", "", "config.json")
	productCode := fs.String("product-code", "", "the MSI's ProductCode")
	tokenStdin := fs.Bool("token-stdin", false, "read the uninstall token from stdin")
	delay := fs.Duration("delay", agentuninstall.StartDelay, "wait before stopping the service")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	m := agentuninstall.Method(*method)
	if !m.Valid() || !filepath.IsAbs(*exe) || !filepath.IsAbs(*cfgPath) {
		_, _ = fmt.Fprintln(stderr, "agent-uninstall-run: needs a known -method and absolute -exe and -config")
		return 2
	}
	var token string
	if *tokenStdin {
		b, err := io.ReadAll(io.LimitReader(stdin, maxTokenBytes))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "agent-uninstall-run: can't read the token")
			return 2
		}
		token = strings.TrimSpace(string(b))
	}

	logPath := agentUninstallLogPathFn()
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	// #nosec G302 G304 -- fixed log path of the agent
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		prev := log.Writer()
		log.SetOutput(f)
		defer func() { log.SetOutput(prev); _ = f.Close() }()
	}

	cleanup := func() {
		svcsub.CleanupAgentData()
		updater.UnregisterBootWatchdog()
	}
	err := runAgentUninstallFn(agentuninstall.RunOptions{
		Install:    agentuninstall.Install{Method: m, ProductCode: *productCode},
		ExePath:    *exe,
		ConfigPath: *cfgPath,
		Delay:      *delay,
		Token:      token,
	}, cleanup)
	removeUninstallerSelfFn()
	if err != nil {
		log.Printf("agent-uninstall: %v", err)
		return 1
	}
	return 0
}
