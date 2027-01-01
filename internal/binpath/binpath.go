// Package binpath resolves well-known system binaries to a fixed absolute
// path before they are passed to os/exec, instead of a bare name that the
// OS resolves by searching $PATH.
//
// Searching PATH for an executable is a PATH-hijacking risk (CWE-426/427):
// if an attacker can write to any directory listed in PATH, or prepend a
// directory they control to it, a malicious binary with the matching name
// runs instead of the real one - a real concern for a service that runs
// with elevated privileges (root/SYSTEM). Resolve checks the binary's real,
// standard install locations (directories only an administrator can write
// to) and only falls back to the bare name - the previous, PATH-searching
// behavior - when none of those fixed locations exist, so an unusual
// install still works rather than breaking outright.
package binpath

import (
	"os"
	"path/filepath"
)

// windowsSystemRoot returns the Windows installation directory (normally
// C:\Windows, but not guaranteed - it's whatever %SystemRoot% says).
func windowsSystemRoot() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return root
	}
	return `C:\Windows`
}

// programFiles returns %ProgramFiles%, normally C:\Program Files.
func programFiles() string {
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		return pf
	}
	return `C:\Program Files`
}

// knownPaths maps a binary name to its candidate absolute paths, most
// common first, keeping only the paths that are absolute on this OS (see
// absoluteOnly). Built once at package init since the Windows entries depend
// on an environment variable.
var knownPaths = absoluteOnly(func() map[string][]string {
	sys32 := filepath.Join(windowsSystemRoot(), "System32")

	return map[string][]string{
		// macOS
		"launchctl":       {"/bin/launchctl"},
		"sh":              {"/bin/sh"},
		"xattr":           {"/usr/bin/xattr"},
		"codesign":        {"/usr/bin/codesign"},
		"security":        {"/usr/bin/security"},
		"spctl":           {"/usr/sbin/spctl"},
		"system_profiler": {"/usr/sbin/system_profiler"},
		"defaults":        {"/usr/bin/defaults"},
		"diskutil":        {"/usr/sbin/diskutil"},
		"dscl":            {"/usr/bin/dscl"},
		"dseditgroup":     {"/usr/sbin/dseditgroup"},
		"ioreg":           {"/usr/sbin/ioreg"},
		"pfctl":           {"/sbin/pfctl"},
		"plutil":          {"/usr/bin/plutil"},
		"pmset":           {"/usr/bin/pmset"},
		"pwpolicy":        {"/usr/bin/pwpolicy"},
		"sysadminctl":     {"/usr/sbin/sysadminctl"},
		"systemsetup":     {"/usr/sbin/systemsetup"},
		"tmutil":          {"/usr/bin/tmutil"},
		"mdls":            {"/usr/bin/mdls"},
		"dsconfigad":      {"/usr/sbin/dsconfigad"},
		"profiles":        {"/usr/bin/profiles"},
		"open":            {"/usr/bin/open"},
		"ifconfig":        {"/sbin/ifconfig", "/usr/sbin/ifconfig"},
		"ipconfig":        {"/usr/sbin/ipconfig"},
		// Homebrew's own prefixes: Apple Silicon, then Intel. Neither is a
		// system directory, but each is fixed, unlike a PATH search.
		"brew": {"/opt/homebrew/bin/brew", "/usr/local/bin/brew"},

		// Linux
		"systemctl":   {"/usr/bin/systemctl", "/bin/systemctl"},
		"systemd-run": {"/usr/bin/systemd-run", "/bin/systemd-run"},
		"smartctl":    {"/usr/sbin/smartctl", "/sbin/smartctl"},
		"dpkg-query":  {"/usr/bin/dpkg-query"},
		"rpm":         {"/usr/bin/rpm", "/bin/rpm"},
		"snap":        {"/usr/bin/snap"},
		"flatpak":     {"/usr/bin/flatpak"},
		"ufw":         {"/usr/sbin/ufw", "/sbin/ufw"},
		"sudo":        {"/usr/bin/sudo"},
		"env":         {"/usr/bin/env", "/bin/env"},

		// Linux accounts (the file DLP scan workers' account).
		"useradd": {"/usr/sbin/useradd", "/sbin/useradd"},
		"userdel": {"/usr/sbin/userdel", "/sbin/userdel"},
		"nologin": {"/usr/sbin/nologin", "/sbin/nologin"},

		// Linux CA bundle (the upload inspection CA, #344).
		"update-ca-certificates": {"/usr/sbin/update-ca-certificates", "/sbin/update-ca-certificates"},

		// Linux firewalls (osinfo/security). firewall-cmd is a Python
		// script under bin; iptables and nft are under sbin.
		"firewall-cmd": {"/usr/bin/firewall-cmd", "/bin/firewall-cmd"},
		"iptables":     {"/usr/sbin/iptables", "/sbin/iptables"},
		"nft":          {"/usr/sbin/nft", "/sbin/nft"},
		// The plain names are the host's default backend; the others read
		// the other one's rules (#748).
		"iptables-save":         {"/usr/sbin/iptables-save", "/sbin/iptables-save"},
		"ip6tables-save":        {"/usr/sbin/ip6tables-save", "/sbin/ip6tables-save"},
		"iptables-legacy-save":  {"/usr/sbin/iptables-legacy-save", "/sbin/iptables-legacy-save"},
		"ip6tables-legacy-save": {"/usr/sbin/ip6tables-legacy-save", "/sbin/ip6tables-legacy-save"},
		"iptables-nft-save":     {"/usr/sbin/iptables-nft-save", "/sbin/iptables-nft-save"},
		"ip6tables-nft-save":    {"/usr/sbin/ip6tables-nft-save", "/sbin/ip6tables-nft-save"},

		// Linux desktop proxy setting (DLP upload redirect, #426)
		"kreadconfig5":  {"/usr/bin/kreadconfig5", "/bin/kreadconfig5"},
		"kreadconfig6":  {"/usr/bin/kreadconfig6", "/bin/kreadconfig6"},
		"kwriteconfig5": {"/usr/bin/kwriteconfig5", "/bin/kwriteconfig5"},
		"kwriteconfig6": {"/usr/bin/kwriteconfig6", "/bin/kwriteconfig6"},
		"dbus-send":     {"/usr/bin/dbus-send", "/bin/dbus-send"},

		// Linux compliance probes (osinfo/security, osinfo/users)
		"auditctl":         {"/usr/sbin/auditctl", "/sbin/auditctl"},
		"chronyc":          {"/usr/bin/chronyc", "/bin/chronyc"},
		"gsettings":        {"/usr/bin/gsettings", "/bin/gsettings"},
		"lastlog":          {"/usr/bin/lastlog", "/bin/lastlog"},
		"lastlog2":         {"/usr/bin/lastlog2", "/bin/lastlog2"},
		"nmcli":            {"/usr/bin/nmcli", "/bin/nmcli"},
		"loginctl":         {"/usr/bin/loginctl", "/bin/loginctl"},
		"needrestart":      {"/usr/sbin/needrestart", "/sbin/needrestart"},
		"needs-restarting": {"/usr/bin/needs-restarting", "/bin/needs-restarting"},
		"ntpq":             {"/usr/bin/ntpq", "/usr/sbin/ntpq"},
		"runuser":          {"/usr/sbin/runuser", "/sbin/runuser", "/usr/bin/runuser"},
		"timedatectl":      {"/usr/bin/timedatectl", "/bin/timedatectl"},
		"getent":           {"/usr/bin/getent", "/bin/getent"},
		"gpasswd":          {"/usr/bin/gpasswd", "/usr/sbin/gpasswd", "/bin/gpasswd"},
		"realm":            {"/usr/sbin/realm", "/sbin/realm"},
		"sshd":             {"/usr/sbin/sshd", "/sbin/sshd"},

		// Linux + macOS (candidates cover both; order doesn't matter since
		// only one OS's paths will ever exist on a given host)
		"bash":    {"/bin/bash", "/usr/bin/bash"},
		"python3": {"/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3"},
		"zsh":     {"/bin/zsh", "/usr/bin/zsh"},
		"ps":      {"/bin/ps", "/usr/bin/ps"},
		"kill":    {"/bin/kill", "/usr/bin/kill"},
		"groups":  {"/usr/bin/groups", "/bin/groups"},
		"id":      {"/usr/bin/id", "/bin/id"},
		"stat":    {"/usr/bin/stat", "/bin/stat"},
		"who":     {"/usr/bin/who", "/bin/who"},
		"last":    {"/usr/bin/last", "/bin/last"},
		// PowerShell 7: Microsoft's packages (Linux, macOS .pkg), Homebrew, snap.
		"pwsh": {
			"/usr/bin/pwsh", "/usr/local/bin/pwsh", "/opt/homebrew/bin/pwsh",
			"/opt/microsoft/powershell/7/pwsh", "/snap/bin/pwsh",
		},

		// Windows - System32 is writable only by admins/TrustedInstaller.
		"powershell": {filepath.Join(sys32, "WindowsPowerShell", "v1.0", "powershell.exe")},
		"taskkill":   {filepath.Join(sys32, "taskkill.exe")},
		"tasklist":   {filepath.Join(sys32, "tasklist.exe")},
		"netsh":      {filepath.Join(sys32, "netsh.exe")},
		"cmd":        {filepath.Join(sys32, "cmd.exe")},
		"auditpol":   {filepath.Join(sys32, "auditpol.exe")},
		"reg":        {filepath.Join(sys32, "reg.exe")},
		"sc.exe":     {filepath.Join(sys32, "sc.exe")},
		"secedit":    {filepath.Join(sys32, "secedit.exe")},
		"dsregcmd":   {filepath.Join(sys32, "dsregcmd.exe")},
		"manage-bde": {filepath.Join(sys32, "manage-bde.exe")},
		"w32tm":      {filepath.Join(sys32, "w32tm.exe")},
		// MDM client: starts an OMA-DM session for an enrollment (#357).
		"deviceenroller": {filepath.Join(sys32, "deviceenroller.exe")},
		"schtasks":       {filepath.Join(sys32, "schtasks.exe")},

		// NVIDIA's driver tool: System32 for current (DCH) drivers, NVSMI for
		// older ones; /usr/bin from the Linux driver packages.
		"nvidia-smi": {
			"/usr/bin/nvidia-smi", "/bin/nvidia-smi",
			filepath.Join(sys32, "nvidia-smi.exe"),
			filepath.Join(programFiles(), "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe"),
		},

		// shutdown exists on all three OSes, at different paths.
		"shutdown": {"/sbin/shutdown", "/usr/sbin/shutdown", filepath.Join(sys32, "shutdown.exe")},
	}
}())

// absoluteOnly drops the candidates that aren't absolute paths on this OS.
// On Windows a Unix path such as /usr/bin/nvidia-smi names a folder on the
// current drive (C:\usr\bin), which any user can create on Windows Server,
// and exec would then run nvidia-smi.exe from it with the service's
// privileges. A Windows path is likewise meaningless on Unix.
func absoluteOnly(m map[string][]string) map[string][]string {
	for name, candidates := range m {
		kept := make([]string, 0, len(candidates))
		for _, c := range candidates {
			if filepath.IsAbs(c) {
				kept = append(kept, c)
			}
		}
		m[name] = kept
	}
	return m
}

// Resolve returns the first of name's known candidate absolute paths that
// actually exists on this host, or name itself (unresolved) if none do -
// including when name has no known candidates at all. The fallback
// preserves the previous PATH-search behavior for that case rather than
// breaking functionality on a non-standard install.
func Resolve(name string) string {
	for _, candidate := range knownPaths[name] {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return name
}

// Lookup is the strict form of Resolve: for a known tool it returns the
// first candidate path that exists, and ok=false when none does, so the
// caller skips the tool instead of searching PATH for it. A name with no
// known candidates is returned unchanged with ok=true.
func Lookup(name string) (path string, ok bool) {
	candidates, known := knownPaths[name]
	if !known {
		return name, true
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, true
		}
	}
	return "", false
}
