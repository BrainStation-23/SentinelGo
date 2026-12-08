// Package agentuninstall removes the agent when the console asks (#578,
// contract: Compliance-OS#1247).
//
// The agent-uninstall task works out how the agent was installed (Detect),
// gets the uninstall token from the server (Grant), checks it, and starts a
// copy of the binary detached as `sentinelgo agent-uninstall-run` (Spawn).
// That copy waits for the task's result to be reported, then runs the Plan:
// it stops and removes the service and deletes the agent's files.
package agentuninstall

import (
	"fmt"
	"path"
	"strings"
)

// Method is how the agent was installed, and so how it is removed. The
// values are part of the contract (§3).
type Method string

// Methods.
const (
	MethodMSI            Method = "msi"             // Windows: generic, read-only or per-agent MSI
	MethodWindowsService Method = "windows_service" // Windows: install.bat
	MethodMacOSPkg       Method = "macos_pkg"       // macOS: the pkg
	MethodLaunchd        Method = "launchd"         // macOS: install.sh
	MethodSystemd        Method = "systemd"         // Linux
)

// Valid reports whether m is a known method.
func (m Method) Valid() bool {
	switch m {
	case MethodMSI, MethodWindowsService, MethodMacOSPkg, MethodLaunchd, MethodSystemd:
		return true
	}
	return false
}

// Names the installers use.
const (
	ServiceName        = "SentinelGo"
	LinuxServiceName   = "sentinelgo"
	LinuxUnitPath      = "/etc/systemd/system/sentinelgo.service"
	LaunchdPlistPath   = "/Library/LaunchDaemons/com.sentinelgo.agent.plist"
	MacOSLogPath       = "/var/log/sentinelgo.log"
	MacOSPkgIdentifier = "com.sentinelgo.agent" // scripts/macos-pkg.sh IDENTIFIER
)

// TokenPlaceholder stands for the token in a plan's command lines. The token
// replaces it only when the command runs, so a plan can be logged.
const TokenPlaceholder = "<uninstall-token>"

// StepKind is what a Step does.
type StepKind int

// Step kinds.
const (
	StepExec          StepKind = iota // run Args
	StepRemoveFile                    // remove Path
	StepRemoveAll                     // remove the folder Path and everything in it
	StepStopService                   // Windows: stop ServiceName and wait
	StepDeleteService                 // Windows: delete ServiceName and its event log source
	StepCleanup                       // what `sentinelgo -uninstall` cleans up, and the update watchdog's boot job
)

// Step is one action of a Plan.
type Step struct {
	Kind StepKind
	Args []string // StepExec: the tool and its arguments
	Path string   // StepRemoveFile, StepRemoveAll
	// Critical: if the step fails, the uninstaller stops and leaves the
	// rest. msiexec is: a refused or failed MSI uninstall rolls back, and
	// deleting the files after it would leave a broken agent.
	Critical bool
}

// String renders the step for the log and golden tests. The token never
// appears: Args hold TokenPlaceholder.
func (s Step) String() string {
	c := ""
	if s.Critical {
		c = " (critical)"
	}
	switch s.Kind {
	case StepExec:
		return "exec " + strings.Join(s.Args, " ") + c
	case StepRemoveFile:
		return "remove " + s.Path + c
	case StepRemoveAll:
		return "remove-all " + s.Path + c
	case StepStopService:
		return "stop-service " + ServiceName + c
	case StepDeleteService:
		return "delete-service " + ServiceName + c
	case StepCleanup:
		return "cleanup" + c
	}
	return fmt.Sprintf("unknown step %d", s.Kind)
}

// Env is what a plan depends on besides the method.
type Env struct {
	GOOS        string
	ProductCode string // MethodMSI
	HasToken    bool   // MethodMSI: pass UNINSTALL_TOKEN
	ExePath     string // the installed binary
	ConfigPath  string // config.json
	SystemRoot  string // Windows: %SystemRoot%
	ProgramData string // Windows: %ProgramData%
}

// MSILogPath is msiexec's verbose log.
func (e Env) MSILogPath() string {
	return winJoin(e.programData(), "SentinelGo", "uninstall.log")
}

func (e Env) programData() string {
	if e.ProgramData != "" {
		return e.ProgramData
	}
	return `C:\ProgramData`
}

func (e Env) systemRoot() string {
	if e.SystemRoot != "" {
		return e.SystemRoot
	}
	return `C:\Windows`
}

// BuildPlan returns the steps that remove the agent installed by m.
func BuildPlan(m Method, e Env) ([]Step, error) {
	var steps []Step
	switch m {
	case MethodMSI:
		if !productCodeRE.MatchString(e.ProductCode) {
			return nil, fmt.Errorf("msi: bad ProductCode %q", e.ProductCode)
		}
		args := []string{winJoin(e.systemRoot(), "System32", "msiexec.exe"), "/x", e.ProductCode, "/qn"}
		if e.HasToken {
			args = append(args, "UNINSTALL_TOKEN="+TokenPlaceholder)
		}
		args = append(args, "/l*v", e.MSILogPath())
		steps = append(steps, Step{Kind: StepExec, Args: args, Critical: true})
	case MethodWindowsService:
		steps = append(steps,
			Step{Kind: StepStopService, Critical: true},
			Step{Kind: StepDeleteService, Critical: true})
	case MethodMacOSPkg, MethodLaunchd:
		steps = append(steps,
			Step{Kind: StepExec, Args: []string{"/bin/launchctl", "bootout", "system", LaunchdPlistPath}},
			Step{Kind: StepRemoveFile, Path: LaunchdPlistPath},
			Step{Kind: StepRemoveFile, Path: MacOSLogPath})
		if m == MethodMacOSPkg {
			steps = append(steps, Step{Kind: StepExec, Args: []string{"/usr/sbin/pkgutil", "--forget", MacOSPkgIdentifier}})
		}
	case MethodSystemd:
		steps = append(steps,
			Step{Kind: StepExec, Args: []string{"systemctl", "stop", LinuxServiceName}},
			Step{Kind: StepExec, Args: []string{"systemctl", "disable", LinuxServiceName}},
			Step{Kind: StepRemoveFile, Path: LinuxUnitPath},
			Step{Kind: StepExec, Args: []string{"systemctl", "daemon-reload"}})
	default:
		return nil, fmt.Errorf("unknown uninstall method %q", m)
	}
	steps = append(steps, Step{Kind: StepCleanup})
	for _, d := range AgentDirs(e.GOOS, e.ExePath, e.ConfigPath) {
		steps = append(steps, Step{Kind: StepRemoveAll, Path: d})
	}
	return steps, nil
}

// AgentDirs are the agent's folders: the binary's and the one holding the
// config folder (/opt/sentinelgo; Program Files\SentinelGo, and
// C:\SentinelGo before #636). A folder is listed only if it is named
// SentinelGo, so a binary run from elsewhere never removes that folder. On
// Windows, an agent's old data folder (LegacyWindowsRoot), which it
// removes once it has moved to Program Files, goes too if it is still
// there.
func AgentDirs(goos, exePath, configPath string) []string {
	// The target OS's path rules, not the host's: plans for every OS are
	// built and tested on every host.
	dir, base := path.Dir, path.Base
	if goos == "windows" {
		dir, base = winDir, winBase
	}
	var out []string
	add := func(d string) {
		if d == "" || !strings.EqualFold(base(d), "sentinelgo") {
			return
		}
		for _, o := range out {
			if strings.EqualFold(o, d) {
				return
			}
		}
		out = append(out, d)
	}
	if exePath != "" {
		add(dir(exePath))
	}
	if configPath != "" {
		add(dir(dir(configPath)))
	}
	if goos == "windows" && len(out) > 0 {
		add(LegacyWindowsRoot)
	}
	return out
}

// LegacyWindowsRoot is the folder that held the Windows agent's data, and
// install.bat's binary, before #636.
const LegacyWindowsRoot = `C:\SentinelGo`

// Windows path helpers that work on every GOOS, so the Windows plan is
// tested everywhere.
func winJoin(parts ...string) string {
	for i := range parts {
		if i > 0 {
			parts[i] = strings.Trim(parts[i], `\`)
		} else {
			parts[i] = strings.TrimRight(parts[i], `\`)
		}
	}
	return strings.Join(parts, `\`)
}

func winDir(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	i := strings.LastIndex(p, `\`)
	if i <= 0 {
		return ""
	}
	d := p[:i]
	if len(d) == 2 && d[1] == ':' { // "C:" is the volume, never an agent folder
		return ""
	}
	return d
}

func winBase(p string) string {
	p = strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`)
	return p[strings.LastIndex(p, `\`)+1:]
}

// RenderPlan is the plan, one step per line.
func RenderPlan(steps []Step) string {
	var b strings.Builder
	for _, s := range steps {
		b.WriteString(s.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// withToken returns args with TokenPlaceholder replaced by token.
func withToken(args []string, token string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, TokenPlaceholder, token)
	}
	return out
}
