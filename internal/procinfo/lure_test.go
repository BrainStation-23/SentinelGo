package procinfo

// End-to-end checks for #580 against the real process table: a process
// another user could start, named sentinelgo and with sentinelgo in its
// arguments, is neither listed nor executed.

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// lureEnv turns the test binary into the lure: with -version it writes a
// marker into the folder the variable names (so a test can tell it was
// executed), otherwise it just stays alive for a while.
const lureEnv = "SENTINELGO_PROCINFO_LURE"

func TestMain(m *testing.M) {
	if dir := os.Getenv(lureEnv); dir != "" {
		if slices.Contains(os.Args[1:], versionFlag) {
			_ = os.WriteFile(filepath.Join(dir, "executed"), nil, 0o600)
			fmt.Println("sentinelgo version v9.9.9-lure")
			os.Exit(0)
		}
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// startLure copies the test binary to <tmp>/sentinelgo[.exe] and starts it
// with sentinelgo in its arguments. It returns the process, the copy's path
// and the folder its marker would go to.
func startLure(t *testing.T) (*exec.Cmd, string, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "sentinelgo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	lure := filepath.Join(dir, name)
	copyFile(t, self, lure)
	marker := t.TempDir()

	cmd := exec.Command(lure, "-run", "sentinelgo", "-config", "sentinelgo")
	cmd.Env = append(os.Environ(), lureEnv+"="+marker)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	waitListed(t, cmd.Process.Pid)
	return cmd, lure, marker
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, err := os.Open(from) // #nosec G304 -- the test binary itself
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700) // #nosec G302 G304 -- an executable in a test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// waitListed waits until the process table shows pid with its executable,
// so the checks below see the lure rather than racing its start.
func waitListed(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		cands, err := listSystemCandidates()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cands {
			if c.pid == pid {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("lure PID %d never appeared in the process table", pid)
}

func assertNotExecuted(t *testing.T, marker string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(marker, "executed")); err == nil {
		t.Fatal("the lure was executed with -version")
	}
}

func TestFindProcesses_IgnoresLure(t *testing.T) {
	cmd, _, marker := startLure(t)

	procs, err := FindProcesses()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		if p.PID == cmd.Process.Pid {
			t.Fatalf("FindProcesses listed the lure: %+v", p)
		}
	}
	assertNotExecuted(t, marker)
}

// The lure passes only when it sits at an install path and its owner passes.
// Its version then comes from running the install path, which is how a real
// agent's version is read, and that is the only execution allowed.
func TestFindProcesses_InstalledPathIsListed(t *testing.T) {
	cmd, lure, marker := startLure(t)
	pid := cmd.Process.Pid

	oldList, oldPaths := listCandidates, installPaths
	t.Cleanup(func() { listCandidates, installPaths = oldList, oldPaths })
	installPaths = func() []string { return []string{lure} }
	t.Setenv(lureEnv, marker) // so `<install path> -version` behaves as the lure
	listCandidates = func() ([]candidate, error) {
		cands, err := listSystemCandidates()
		for i := range cands {
			if cands[i].pid == pid {
				cands[i].ownerOK = true // CI doesn't run as root
			}
		}
		return cands, err
	}

	procs, err := FindProcesses()
	if err != nil {
		t.Fatal(err)
	}
	idx := slices.IndexFunc(procs, func(p ProcessInfo) bool { return p.PID == pid })
	if idx < 0 {
		t.Fatalf("FindProcesses = %+v, want PID %d at its install path", procs, pid)
	}
	if procs[idx].Version != "v9.9.9-lure" {
		t.Errorf("version = %q, want v9.9.9-lure from <install path> -version", procs[idx].Version)
	}
	if _, err := os.Stat(filepath.Join(marker, "executed")); err != nil {
		t.Errorf("the install path wasn't run for the version: %v", err)
	}
}
