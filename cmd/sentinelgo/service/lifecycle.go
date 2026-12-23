package service

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"sentinelgo/internal/binpath"
	"sentinelgo/internal/config"
	"sentinelgo/internal/dlp/scanworker"
	"sentinelgo/internal/dlp/session"
	"sentinelgo/internal/dlp/uploadproxy"
	"sentinelgo/internal/macbundle"
	"sentinelgo/internal/macsign"
	"sentinelgo/internal/yara/scan"
)

// HandleInstall installs SentinelGo as a system service (launchd on macOS,
// platform-native elsewhere) and starts it.
func HandleInstall(svc AgentService) {
	if runtime.GOOS == "darwin" {
		fmt.Println("Installing SentinelGo as launchd service...")

		// Remove the quarantine flag macOS attaches to downloaded binaries,
		// sign ad-hoc unless the release already carries a certificate
		// signature (#352), and register the binary with Gatekeeper, so the
		// daemon starts without an "unidentified developer" prompt. The
		// full build runs from its bundle once the pkg installed it (#693),
		// and nothing inside the bundle is ever re-signed.
		binaryPath := macbundle.InstalledBinary()
		if macsign.PrepareBinary(binaryPath) {
			fmt.Println("Keeping the binary's certificate signature.")
		}
		removeLegacyBinary()

		if err := createLaunchdPlist(); err != nil {
			log.Fatalf("Failed to create launchd plist: %v", err)
		}

		if err := loadLaunchdService(); err != nil {
			log.Fatalf("Failed to load launchd service: %v", err)
		}

		// #nosec G204 - binpath.Resolve returns a fixed, verified absolute path or the literal name; not attacker input
		startCmd := exec.Command(binpath.Resolve("launchctl"), "start", "com.sentinelgo.agent")
		if err := startCmd.Run(); err != nil {
			log.Printf("Warning: launchctl start failed (service may already be running): %v", err)
		}

		fmt.Println("SentinelGo service installed and started successfully!")
		fmt.Println("Service will start automatically on system boot.")
		fmt.Println("Logs: /var/log/sentinelgo.log and /var/log/sentinelgo.err")
		return
	}

	if err := svc.Install(); err != nil {
		log.Fatalf("Failed to install service: %v", err)
	}
	if err := logger.Info("Service installed"); err != nil {
		log.Printf("Warning: failed to log service installation: %v", err)
	}

	if err := svc.Start(); err != nil {
		log.Printf("Warning: failed to start service: %v", err)
		return
	}
	if err := logger.Info("Service started"); err != nil {
		log.Printf("Warning: failed to log service start: %v", err)
	}
	fmt.Println("SentinelGo service installed and started successfully!")
	if runtime.GOOS == "windows" {
		fmt.Println("Service will start automatically on system boot.")
	}
}

// cleanupDLPHelpers removes the DLP session helper definitions (LaunchAgent,
// systemd user unit, XDG autostart), the scan workers' account on macOS and
// Linux (shared by file DLP and threat hunting), and threat hunting's cache,
// state and event queue (#416). The service removes the helpers when it
// stops cleanly; this covers an abrupt exit before uninstall.
func cleanupDLPHelpers() {
	if err := session.CleanupHelpers(); err != nil {
		log.Printf("Warning: failed to remove DLP session helpers: %v", err)
	}
	if err := scanworker.RemoveScanAccount(); err != nil {
		log.Printf("Warning: failed to remove the DLP scan account: %v", err)
	}
	if err := scan.RemoveLocalData(filepath.Dir(config.GetDefaultConfigPath())); err != nil {
		log.Printf("Warning: failed to remove the threat hunting (YARA) data: %v", err)
	}
	// Upload inspection (#344): the system proxy setting and the CA.
	if err := uploadproxy.NewRedirector(filepath.Dir(config.GetDefaultConfigPath())).Remove(); err != nil {
		log.Printf("Warning: failed to remove the DLP upload redirect: %v", err)
	}
	if err := uploadproxy.RemoveDirectBlock(); err != nil {
		log.Printf("Warning: failed to remove the DLP upload direct block: %v", err)
	}
	if err := uploadproxy.NewTruster().Untrust(); err != nil {
		log.Printf("Warning: failed to remove the DLP upload inspection CA: %v", err)
	}
}

// CleanupAgentData is what HandleUninstall cleans up besides the service,
// for agent-uninstall's detached uninstaller (#578).
func CleanupAgentData() { cleanupDLPHelpers() }

// HandleUninstall removes the SentinelGo system service.
func HandleUninstall(svc AgentService) {
	if runtime.GOOS == "darwin" {
		fmt.Println("Uninstalling SentinelGo launchd service...")

		if err := unloadLaunchdService(); err != nil {
			log.Printf("Warning: Failed to unload launchd service: %v", err)
		}

		if err := removeLaunchdPlist(); err != nil {
			log.Fatalf("Failed to remove launchd plist: %v", err)
		}
		cleanupDLPHelpers()

		fmt.Println("SentinelGo service uninstalled successfully!")
		return
	}

	if err := svc.Uninstall(); err != nil {
		log.Fatalf("Failed to uninstall service: %v", err)
	}
	cleanupDLPHelpers()
	if err := logger.Info("Service uninstalled"); err != nil {
		log.Fatalf("Failed to log service uninstallation: %v", err)
	}
}

// RunForeground runs the agent in console/foreground mode until an interrupt
// signal is received. It goes through the same Program.Start/Stop path as the
// service, so first-boot enrollment (#351) and its retry loop run here too:
// LaunchDaemons and systemd units written before #399 start the agent with
// -run. When the start fails (the process lock is held, the config is
// invalid, ...) it returns the error without waiting; StartExitCode maps it to
// an exit code.
func RunForeground(prg *Program) error {
	fmt.Printf("Starting SentinelGo v%s in foreground mode\n", config.Version)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)

	if err := runUntilSignal(prg, sigChan); err != nil {
		log.Printf("Not starting: %v", err)
		fmt.Printf("Error: %v\n", err)
		return err
	}
	fmt.Println("SentinelGo stopped")
	return nil
}

// runUntilSignal starts prg, waits for a signal on sig, then stops it. A
// failed start returns at once, so a supervisor (launchd KeepAlive, systemd)
// sees the process exit and restarts it instead of it idling without an agent.
func runUntilSignal(prg *Program, sig <-chan os.Signal) error {
	if err := prg.Start(nil); err != nil {
		return err
	}
	<-sig
	return prg.Stop(nil)
}

// RunAsService hands control to the platform service manager. A failed run
// exits with StartExitCode, never 0, so launchd and systemd record the failure
// and apply their restart policy.
func RunAsService(svc AgentService) {
	if err := svc.Run(); err != nil {
		if lerr := logger.Errorf("Service failed: %v", err); lerr != nil {
			log.Printf("Warning: failed to log service error: %v", lerr)
		}
		os.Exit(int(StartExitCode(err)))
	}
}

// Seams for tests.
var (
	selfExe = os.Executable
	// legacyBinaries are the bare binary and its update backup.
	legacyBinaries = []string{macbundle.LegacyBinary, macbundle.LegacyBinary + ".backup"}
)

// removeLegacyBinary deletes the bare /opt/sentinelgo/sentinelgo, and its
// update backup, once the agent installs itself from its bundle (#693): the
// pkg's postinstall runs `-install` from the bundle, and the old binary
// would only confuse a later install script or status check. A bare binary
// that installs itself leaves everything as it is.
func removeLegacyBinary() {
	exe, err := selfExe()
	if err != nil || exe != macbundle.BundleBinary {
		return
	}
	for _, p := range legacyBinaries {
		if err := os.Remove(p); err == nil {
			fmt.Printf("Removed the previous binary %s; the agent now runs from %s\n", p, macbundle.BundlePath)
		} else if !os.IsNotExist(err) {
			log.Printf("Warning: could not remove the previous binary %s: %v", p, err)
		}
	}
}
