//go:build linux

package security

// Hermetic tests for the Linux security collectors. securityRunCommand and
// securityRunCommandOutput return fixture output for exactly the commands a
// test expects (anything else fails as "not installed"), and
// securityHostRoot points every absolute path at a fake root filesystem in
// t.TempDir(). Nothing here reads the host's /proc, /sys or /etc.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

type linuxCmdResult struct {
	out    string // what the command writes to stdout
	stderr string // what the command writes to stderr
	code   int
}

// stubLinuxSecurityCommands replaces both command runners. outputs is keyed by
// the space-joined command line; RunCommand succeeds only for code 0 and sees
// only stdout, while RunCommandOutput returns the code as-is and sees stdout
// followed by stderr (mirroring the real helpers' Output vs CombinedOutput).
func stubLinuxSecurityCommands(t *testing.T, outputs map[string]linuxCmdResult) {
	t.Helper()
	origRun, origOut, origLookup := securityRunCommand, securityRunCommandOutput, securityLookupBinary
	t.Cleanup(func() {
		securityRunCommand = origRun
		securityRunCommandOutput = origOut
		securityLookupBinary = origLookup
	})
	securityLookupBinary = fakeLookupBinary
	lookup := func(name string, args []string) (linuxCmdResult, bool) {
		r, ok := outputs[strings.Join(append([]string{name}, args...), " ")]
		return r, ok
	}
	securityRunCommand = func(name string, args ...string) (string, error) {
		r, ok := lookup(name, args)
		if !ok {
			return "", errors.New("command not available")
		}
		if r.code != 0 {
			return "", errors.New("exit status")
		}
		return r.out, nil
	}
	securityRunCommandOutput = func(name string, args ...string) (string, int, error) {
		r, ok := lookup(name, args)
		if !ok {
			return "", -1, errors.New("command not available")
		}
		return r.out + r.stderr, r.code, nil
	}
}

// cmdOK is shorthand for a successful command with the given stdout.
func cmdOK(out string) linuxCmdResult { return linuxCmdResult{out: out} }

// stubLinuxSecurityRoot points securityHostRoot at an empty fake root.
func stubLinuxSecurityRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	orig := securityHostRoot
	t.Cleanup(func() { securityHostRoot = orig })
	securityHostRoot = root
	return root
}

// writeRootFile writes content at the absolute path p inside the fake root.
func writeRootFile(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkRootDir(t *testing.T, root, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(p)), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestCollectSecurity_EndToEnd(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	writeRootFile(t, root, "/etc/ssh/sshd_config",
		"# managed\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nPubkeyAuthentication yes\n")
	writeRootFile(t, root, "/etc/group", "root:x:0:\nsudo:x:27:alice\n")
	writeRootFile(t, root, "/sys/fs/selinux/enforce", "1\n")
	mkRootDir(t, root, "/sys/kernel/security/apparmor")
	writeRootFile(t, root, "/sys/kernel/security/lockdown", "none [integrity] confidentiality\n")
	mkRootDir(t, root, "/sys/module/usb_storage")
	writeRootFile(t, root, "/dev/tpm0", "")
	writeRootFile(t, root, "/sys/class/tpm/tpm0/tpm_version_major", "2\n")
	writeRootFile(t, root, "/proc/1/comm", "systemd\n")
	writeRootFile(t, root, "/usr/bin/apt-get", "")

	stubLinuxSecurityCommands(t, map[string]linuxCmdResult{
		"ufw status":              cmdOK("Status: active\n\nTo Action From\n"),
		unitShow("clamav-daemon"): unitProps("loaded", "active", "enabled"),
		unitShow("osqueryd"):      unitProps("loaded", "active", "enabled"),
		"mokutil --sb-state":      cmdOK("SecureBoot enabled\n"),
		lsblkCmd:                  cmdOK(lsblkLUKSRoot),
		"apt-get -s upgrade":      cmdOK("Inst openssl [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.16 Ubuntu:22.04/jammy-security [amd64])\n"),
	})

	info := collectSecurity()

	if fwOn(info.FirewallEnabled) != "true" || len(info.FirewallProfiles) != 1 || info.FirewallProfiles[0].Name != "ufw" {
		t.Errorf("firewall = %v %+v", fwOn(info.FirewallEnabled), info.FirewallProfiles)
	}
	if len(info.AntivirusProducts) != 1 || info.AntivirusProducts[0].Name != "ClamAV" ||
		info.AntivirusProducts[0].Enabled != "enabled" {
		t.Errorf("AV products = %+v", info.AntivirusProducts)
	}
	if len(info.AntivirusProtection.Products) != 1 || info.AntivirusProtection.Products[0].ScanInfo == nil {
		t.Errorf("AV protection = %+v", info.AntivirusProtection)
	}
	if info.CoreIsolation.SELinuxMode != "enforcing" || !info.CoreIsolation.AppArmorEnabled ||
		info.CoreIsolation.KernelLockdown != "integrity" {
		t.Errorf("core isolation = %+v", info.CoreIsolation)
	}
	if info.KernelHardening.SELinuxMode != "enforcing" || info.KernelHardening.USBMassStorageEnabled != "enabled" {
		t.Errorf("kernel hardening = %+v", info.KernelHardening)
	}
	if info.SecureBootEnabled != "enabled" || info.USBMassStorageEnabled != "enabled" {
		t.Errorf("secure boot = %q, usb = %q", info.SecureBootEnabled, info.USBMassStorageEnabled)
	}
	if info.DeviceEncryption.EncryptionProvider != "LUKS" {
		t.Errorf("encryption = %+v", info.DeviceEncryption)
	}
	if info.HardwareSecurity.TPMStatus != "Enabled" || info.HardwareSecurity.TPMVersion != "2.0" ||
		info.HardwareSecurity.SecureBootStatus != "enabled" {
		t.Errorf("hardware = %+v", info.HardwareSecurity)
	}
	id := info.IdentityAccessControl
	if id.SSHRootLogin != "Disabled" || id.SSHPasswordAuth != "Disabled" || id.SudoPrivilege != "Configured" ||
		!reflect.DeepEqual(id.PendingSecurityPatches, shared.Int(1)) || id.PatchComplianceStatus != "Non-Compliant" {
		t.Errorf("identity = %+v", id)
	}
	if info.NetworkExposureAccess.SSHKeyAuthStatus != "Enabled" ||
		info.NetworkExposureAccess.SSHRootLoginStatus != "Disabled" {
		t.Errorf("network exposure = %+v", info.NetworkExposureAccess)
	}
	if len(info.EDRXDRDetection.Agents) != 1 || info.EDRXDRDetection.Agents[0].AgentName != "Osquery" {
		t.Errorf("EDR = %+v", info.EDRXDRDetection)
	}
}

// collectSecurity runs its checks at the same time and times each of them
// (#682): the package-manager query, Secure Boot and the firewall each wait
// until all three have started, which never happens one after another.
func TestCollectSecurity_RunsChecksTogether(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	writeRootFile(t, root, "/usr/bin/apt-get", "")
	stubLinuxSecurityCommands(t, map[string]linuxCmdResult{
		"apt-get -s upgrade": cmdOK("Inst openssl [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.16 Ubuntu:22.04/jammy-security [amd64])\n"),
		"mokutil --sb-state": cmdOK("SecureBoot enabled\n"),
		"ufw status":         cmdOK("Status: active\n"),
	})
	meet := rendezvous(t, "apt-get -s upgrade", "mokutil --sb-state", "ufw status")
	run := securityRunCommand
	securityRunCommand = func(name string, args ...string) (string, error) {
		meet(strings.Join(append([]string{name}, args...), " "))
		return run(name, args...)
	}

	info := collectSecurity()

	assertCheckTimings(t, []string{
		"pending_security_patches", "device_encryption", "hardware_security", "ssh_config",
		"firewall_profiles", "antivirus", "core_isolation", "secure_boot", "listening_ports",
		"usb_storage", "edr",
		"screen_lock", "password_policy", "auto_login", "systemd_units", "processes",
	})
	if id := info.IdentityAccessControl; !reflect.DeepEqual(id.PendingSecurityPatches, shared.Int(1)) || id.PatchComplianceStatus != "Non-Compliant" {
		t.Errorf("identity = %+v, want the pending patch from its own check", id)
	}
	if info.SecureBootEnabled != "enabled" || fwOn(info.FirewallEnabled) != "true" {
		t.Errorf("secure boot = %q, firewall = %v", info.SecureBootEnabled, fwOn(info.FirewallEnabled))
	}
}

const (
	iptablesOpen   = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
	iptablesDocker = "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N DOCKER\n-N DOCKER-USER\n" +
		"-A FORWARD -j DOCKER-USER\n-A DOCKER ! -i docker0 -o docker0 -j DROP\n-A DOCKER-USER -j RETURN\n"
	iptablesFinalDrop = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n" +
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j DROP\n"
	iptablesBlocklist = "-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 3306 -j DROP\n"
	nftInputDrop      = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n"
)

// stubMissingTools makes the named tools look not installed.
func stubMissingTools(names ...string) {
	inner := securityLookupBinary
	securityLookupBinary = func(name string) (string, error) {
		if slices.Contains(names, name) {
			return "", errors.New("not installed")
		}
		return inner(name)
	}
}

func TestCollectLinuxFirewall(t *testing.T) {
	ufwOff := cmdOK("Status: inactive\n")
	cases := []struct {
		name    string
		cmds    map[string]linuxCmdResult
		missing []string
		want    []shared.FirewallProfile
		state   string
		enabled string
		smb     string // verdict for a listening SMB port
	}{
		{"ufw active", map[string]linuxCmdResult{"ufw status": cmdOK("Status: active\n")}, nil,
			[]shared.FirewallProfile{{Name: "ufw", Enabled: true}}, "Enabled", "true", firewallUnknown},
		{"ufw inactive, firewalld running", map[string]linuxCmdResult{"ufw status": ufwOff, "firewall-cmd --state": cmdOK("running\n")}, nil,
			[]shared.FirewallProfile{{Name: "firewalld", Enabled: true}}, "Enabled", "true", firewallUnknown},
		{"ufw inactive, nft input drop", map[string]linuxCmdResult{"ufw status": ufwOff, "iptables -S": cmdOK(iptablesOpen), "nft list ruleset": cmdOK(nftInputDrop)}, nil,
			[]shared.FirewallProfile{{Name: "nftables", Enabled: true}}, "Enabled", "true", firewallUnknown},
		{"ACCEPT policy with a final DROP", map[string]linuxCmdResult{"iptables -S": cmdOK(iptablesFinalDrop)}, nil,
			[]shared.FirewallProfile{{Name: "iptables", Enabled: true}}, "Enabled", "true", firewallUnknown},
		{"ufw inactive, open iptables", map[string]linuxCmdResult{"ufw status": ufwOff, "iptables -S": cmdOK(iptablesOpen)}, nil,
			[]shared.FirewallProfile{{Name: "ufw"}}, "Disabled", "false", firewallDisabled},
		{"firewalld stopped, empty nftables", map[string]linuxCmdResult{
			"firewall-cmd --state": {stderr: "not running\n", code: 252}, "nft list ruleset": cmdOK("")}, nil,
			[]shared.FirewallProfile{{Name: "firewalld"}}, "Disabled", "false", firewallDisabled},
		{"Docker's chains only", map[string]linuxCmdResult{"iptables -S": cmdOK(iptablesDocker)}, nil,
			[]shared.FirewallProfile{{Name: "iptables"}}, "Disabled", "false", firewallDisabled},
		{"one blocked port", map[string]linuxCmdResult{"iptables -S": cmdOK(iptablesBlocklist)}, nil,
			[]shared.FirewallProfile{{Name: "iptables"}}, "Disabled", "false", firewallUnknown},
		{"every command fails", nil, nil, nil, "Unknown", "unknown", firewallUnknown},
		{"ufw inactive, rules unreadable", map[string]linuxCmdResult{"ufw status": ufwOff}, nil, nil, "Unknown", "unknown", firewallUnknown},
		{"no firewall installed is off (#711)", nil, []string{"iptables", "nft"}, nil, "Disabled", "false", firewallDisabled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stubLinuxSecurityRoot(t)
			stubLinuxSecurityCommands(t, c.cmds)
			stubMissingTools(c.missing...)
			fw := collectLinuxFirewall()
			if !reflect.DeepEqual(fw.profiles, c.want) {
				t.Errorf("profiles = %+v, want %+v", fw.profiles, c.want)
			}
			sec, enabled := fw.report()
			if sec.FirewallState != c.state || fwOn(enabled) != c.enabled {
				t.Errorf("got %q, enabled %s; want %q, %s", sec.FirewallState, fwOn(enabled), c.state, c.enabled)
			}
			if got, _ := vp(linuxFirewallCheck(fw, nil)(smbPort)); got != c.smb {
				t.Errorf("SMB verdict = %q, want %q", got, c.smb)
			}
		})
	}
}

// unitShow and unitProps are the command and output of systemdUnitState.
func unitShow(unit string) string {
	return "systemctl show " + unit + " -p LoadState -p ActiveState -p UnitFileState"
}

func unitProps(load, active, file string) linuxCmdResult {
	return cmdOK("LoadState=" + load + "\nActiveState=" + active + "\nUnitFileState=" + file + "\n")
}

func TestCollectAV(t *testing.T) {
	stubLinuxSecurityCommands(t, map[string]linuxCmdResult{
		// One product under two unit names is reported once.
		unitShow("clamav-daemon"): unitProps("loaded", "active", "enabled"),
		unitShow("clamd"):         unitProps("loaded", "active", "enabled"),
		unitShow("falcon-sensor"): unitProps("loaded", "inactive", "disabled"),
		unitShow("sophos-spl"):    unitProps("loaded", "failed", "enabled"),
		// systemctl show succeeds for a unit that doesn't exist, and calls it
		// inactive just like a stopped one (#718).
		unitShow("ds_agent"): unitProps("not-found", "inactive", ""),
	})
	product := func(name, enabled string) shared.AntivirusProduct {
		return shared.AntivirusProduct{Name: name, Enabled: enabled, UpToDate: "unknown", Source: "service"}
	}
	want := []shared.AntivirusProduct{product("ClamAV", "enabled"), product(crowdStrikeFalconName, "disabled"), product("Sophos", "disabled")}
	if got := collectAV(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	stubLinuxSecurityCommands(t, nil)
	if got := collectAV(); got != nil {
		t.Errorf("systemctl fails: got %+v, want none", got)
	}
}

// Fedora / RHEL: only the templated clamd@scan unit runs; the Debian names
// are not units there (#652). The running unit decides, whatever its place in
// the list.
func TestCollectAV_ClamdScan(t *testing.T) {
	for _, first := range []string{"not-found", "loaded"} {
		stubLinuxSecurityCommands(t, map[string]linuxCmdResult{
			unitShow("clamav-daemon"): unitProps(first, "inactive", ""),
			unitShow("clamd"):         unitProps("not-found", "inactive", ""),
			unitShow("clamd@scan"):    unitProps("loaded", "active", "enabled"),
		})
		got := collectAV()
		if len(got) != 1 || got[0].Name != "ClamAV" || got[0].Enabled != "enabled" {
			t.Fatalf("clamav-daemon %s: got %+v, want one enabled ClamAV", first, got)
		}
	}
}

func TestBuildAVProtection(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	writeRootFile(t, root, "/var/log/clamav/clamav.log",
		"Wed Oct  7 02:00:00 2026 -> ----------- SCAN SUMMARY -----------\n"+
			"Known viruses: 8700000\n"+
			"Scanned files: 1234\n"+
			"Infected files: 2\n")

	got := buildAVProtection([]shared.AntivirusProduct{
		{Name: "ClamAV", Enabled: "enabled"},
		{Name: "Sophos", Enabled: "disabled"},
		{Name: "Other", Enabled: "weird"},
	})
	if len(got.Products) != 3 {
		t.Fatalf("got %+v", got)
	}
	clam := got.Products[0]
	if clam.RealTimeProtectionState != "Enabled" || clam.ServiceStatus != "Running" || clam.ScanInfo == nil {
		t.Fatalf("ClamAV = %+v", clam)
	}
	scan := clam.ScanInfo
	if scan.LastScanTime != "Wed Oct  7 02:00:00 2026" || scan.ScannedFilesCount != 1234 ||
		scan.ScanResult != "Threats Detected" || len(scan.RecentThreats) != 1 {
		t.Errorf("scan = %+v", scan)
	}
	if got.Products[1].RealTimeProtectionState != "Disabled" || got.Products[1].ServiceStatus != "Stopped" ||
		got.Products[1].ScanInfo != nil {
		t.Errorf("Sophos = %+v", got.Products[1])
	}
	if got.Products[2].RealTimeProtectionState != "Unknown" {
		t.Errorf("Other = %+v", got.Products[2])
	}
}

func TestCollectClamAVScanInfo_NoLog(t *testing.T) {
	stubLinuxSecurityRoot(t)
	scan := collectClamAVScanInfo()
	if scan.LastScanTime != "Unknown" || scan.ScanResult != "Unknown" || scan.ScanType != "Scheduled/On-Demand" {
		t.Errorf("scan = %+v", scan)
	}
}

func TestParseClamAVLogLine(t *testing.T) {
	var scan shared.SecurityScanInfo
	scan.ScanResult = "Clean"
	parseClamAVLogLine("Infected files: 0", &scan)
	parseClamAVLogLine("Scanned files: lots", &scan)
	parseClamAVLogLine("SCAN SUMMARY", &scan) // too short for a timestamp
	if scan.ScanResult != "Clean" || scan.ScannedFilesCount != 0 || scan.LastScanTime != "" {
		t.Errorf("scan = %+v", scan)
	}
	if _, ok := parseClamAVCount("no separator"); ok {
		t.Error("parseClamAVCount accepted a line without ':'")
	}
}

// clamscanLogTwoScans is a clamav.log holding two scans with clamd-style
// "<ctime> -> " prefixes: an older one (Oct 6, 500 files, 1 infected) and the
// newest one (Oct 7, 1234 files, 2 infected), followed by a clamd self-check.
const clamscanLogTwoScans = `Tue Oct  6 02:00:00 2026 -> +++ Started at Tue Oct  6 02:00:00 2026
Tue Oct  6 02:00:05 2026 -> /home/alice/Downloads/eicar.com: Eicar-Signature FOUND
Tue Oct  6 02:00:09 2026 -> ----------- SCAN SUMMARY -----------
Tue Oct  6 02:00:09 2026 -> Known viruses: 8700000
Tue Oct  6 02:00:09 2026 -> Engine version: 1.0.7
Tue Oct  6 02:00:09 2026 -> Scanned directories: 40
Tue Oct  6 02:00:09 2026 -> Scanned files: 500
Tue Oct  6 02:00:09 2026 -> Infected files: 1
Tue Oct  6 02:00:09 2026 -> Data scanned: 12.50 MB
Tue Oct  6 02:00:09 2026 -> Time: 9.012 sec (0 m 9 s)
Wed Oct  7 02:00:00 2026 -> +++ Started at Wed Oct  7 02:00:00 2026
Wed Oct  7 02:00:04 2026 -> /tmp/a/eicar.com: Eicar-Signature FOUND
Wed Oct  7 02:00:06 2026 -> /tmp/b/eicar.zip: Eicar-Signature FOUND
Wed Oct  7 02:00:11 2026 -> ----------- SCAN SUMMARY -----------
Wed Oct  7 02:00:11 2026 -> Known viruses: 8700000
Wed Oct  7 02:00:11 2026 -> Engine version: 1.0.7
Wed Oct  7 02:00:11 2026 -> Scanned directories: 41
Wed Oct  7 02:00:11 2026 -> Scanned files: 1234
Wed Oct  7 02:00:11 2026 -> Infected files: 2
Wed Oct  7 02:00:11 2026 -> Data scanned: 30.00 MB
Wed Oct  7 02:00:11 2026 -> Time: 11.204 sec (0 m 11 s)
Wed Oct  7 02:10:11 2026 -> SelfCheck: Database status OK.
`

// TestCollectClamAVScanInfo_NewestTimestampedScan is the regression test for
// issue #112: the newest summary must win, and timestamped count lines must
// parse the count after the label, not the time's minutes.
func TestCollectClamAVScanInfo_NewestTimestampedScan(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	writeRootFile(t, root, "/var/log/clamav/clamav.log", clamscanLogTwoScans)

	scan := collectClamAVScanInfo()
	if scan.LastScanTime != "Wed Oct  7 02:00:11 2026" {
		t.Errorf("LastScanTime = %q, want the newest summary's time", scan.LastScanTime)
	}
	if scan.ScannedFilesCount != 1234 {
		t.Errorf("ScannedFilesCount = %d, want 1234", scan.ScannedFilesCount)
	}
	if scan.ScanResult != "Threats Detected" || len(scan.RecentThreats) != 1 {
		t.Fatalf("ScanResult = %q, RecentThreats = %+v; want one threat entry from the newest scan",
			scan.ScanResult, scan.RecentThreats)
	}
	if scan.RecentThreats[0].DetectionTime != "Wed Oct  7 02:00:11 2026" {
		t.Errorf("DetectionTime = %q", scan.RecentThreats[0].DetectionTime)
	}
}

// TestCollectClamAVScanInfo_NewestScanClean: plain clamscan --log output (no
// timestamps) where an older scan found a threat but the newest is clean.
func TestCollectClamAVScanInfo_NewestScanClean(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	writeRootFile(t, root, "/var/log/clamav/clamav.log", `/home/alice/eicar.com: Eicar-Signature FOUND

----------- SCAN SUMMARY -----------
Known viruses: 8700000
Engine version: 1.0.7
Scanned directories: 40
Scanned files: 500
Infected files: 1
Data scanned: 12.50 MB
Start Date: 2026:10:06 02:00:00
End Date:   2026:10:06 02:00:09

----------- SCAN SUMMARY -----------
Known viruses: 8700000
Engine version: 1.0.7
Scanned directories: 41
Scanned files: 1234
Infected files: 0
Data scanned: 30.00 MB
Start Date: 2026:10:07 02:00:00
End Date:   2026:10:07 02:00:11
`)

	scan := collectClamAVScanInfo()
	if scan.ScannedFilesCount != 1234 {
		t.Errorf("ScannedFilesCount = %d, want 1234", scan.ScannedFilesCount)
	}
	if scan.ScanResult != "Clean" || len(scan.RecentThreats) != 0 {
		t.Errorf("ScanResult = %q, RecentThreats = %+v; want the newest (clean) scan only",
			scan.ScanResult, scan.RecentThreats)
	}
	if scan.LastScanTime != "Unknown" {
		t.Errorf("LastScanTime = %q, want Unknown for an untimestamped summary", scan.LastScanTime)
	}
}

func TestParseClamAVCount_Timestamped(t *testing.T) {
	got, ok := parseClamAVCount("Wed Oct  7 02:00:01 2026 -> Infected files: 2")
	if !ok || got != 2 {
		t.Errorf("parseClamAVCount = %d, %v; want 2, true", got, ok)
	}
}

func TestCollectEDRInfo(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	writeRootFile(t, root, "/proc/1/comm", "systemd\n")
	writeRootFile(t, root, "/proc/4242/comm", "wazuh-agentd\n")
	writeRootFile(t, root, "/proc/uptime", "12345.67 54321.00\n") // non-dir entry
	mkRootDir(t, root, "/proc/self")                              // non-numeric dir
	mkRootDir(t, root, "/proc/77")                                // exited between ReadDir and ReadFile

	stubLinuxSecurityCommands(t, map[string]linuxCmdResult{
		unitShow("sentinelone"):   unitProps("loaded", "active", "enabled"),
		unitShow("osqueryd"):      unitProps("loaded", "inactive", "disabled"),
		unitShow("velociraptor"):  unitProps("loaded", "failed", "enabled"),
		unitShow("wazuh-agent"):   unitProps("not-found", "inactive", ""),
		unitShow("falcon-sensor"): unitProps("not-found", "inactive", ""),
	})

	agents := map[string]shared.EDRXDRAgentDetails{}
	for _, a := range collectEDRInfo().Agents {
		agents[a.AgentName] = a
	}
	if len(agents) != 4 {
		t.Fatalf("agents = %+v", agents)
	}

	s1 := agents["SentinelOne Singularity"]
	if !s1.Running || !s1.Healthy || s1.Disabled || s1.ServiceStatus != "Running" || !s1.Installed {
		t.Errorf("SentinelOne = %+v", s1)
	}
	wz := agents["Wazuh Agent"] // detected via /proc only
	if !wz.Running || !wz.Healthy || wz.Disabled {
		t.Errorf("Wazuh = %+v", wz)
	}
	oq := agents["Osquery"]
	if oq.Running || !oq.Stopped || !oq.Disabled || !oq.Unhealthy || !oq.Offline || oq.HealthStatus != "Unhealthy" {
		t.Errorf("Osquery = %+v", oq)
	}
	vr := agents["Velociraptor"]
	if vr.Running || !vr.Stopped {
		t.Errorf("Velociraptor = %+v", vr)
	}
}

func TestRunningProcNames_NoProc(t *testing.T) {
	stubLinuxSecurityRoot(t)
	if got := runningProcNames(); len(got) != 0 {
		t.Errorf("got %v, want empty", got)
	}
}

const lsblkCmd = "lsblk --json -o NAME,TYPE,FSTYPE,MOUNTPOINTS"

const lsblkLUKSRoot = `{"blockdevices":[{"name":"sda","type":"disk","fstype":null,"mountpoints":[null],"children":[
	{"name":"sda3","type":"part","fstype":"crypto_LUKS","mountpoints":[null],"children":[
		{"name":"root","type":"crypt","fstype":"ext4","mountpoints":["/"]}]}]}]}`

func TestCollectDeviceEncryption(t *testing.T) {
	cases := []struct {
		name                       string
		cmds                       map[string]linuxCmdResult
		status, provider, protects string
	}{
		{"LUKS root", map[string]linuxCmdResult{lsblkCmd: cmdOK(lsblkLUKSRoot)}, "Encrypted", "LUKS", "Enabled"},
		{"no LUKS", map[string]linuxCmdResult{lsblkCmd: cmdOK(`{"blockdevices":[{"name":"sda1","fstype":"ext4","mountpoints":["/"]}]}`)}, "Unencrypted", "None", "Disabled"},
		{"old lsblk without MOUNTPOINTS", map[string]linuxCmdResult{
			"lsblk --json -o NAME,TYPE,FSTYPE,MOUNTPOINT": cmdOK(`{"blockdevices":[{"name":"sda1","fstype":"ext4","mountpoint":"/"}]}`),
		}, "Unencrypted", "None", "Disabled"},
		{"lsblk fails", nil, "Unknown", "Unknown", "Unknown"},
		{"lsblk prints no JSON", map[string]linuxCmdResult{lsblkCmd: cmdOK("lsblk: error\n")}, "Unknown", "Unknown", "Unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stubLinuxSecurityCommands(t, c.cmds)
			got := collectDeviceEncryption()
			if got.EncryptionStatus != c.status || got.EncryptionProvider != c.provider ||
				got.ProtectionStatus != c.protects || got.RecoveryKeyBackupStatus != "Unknown" {
				t.Errorf("got %+v, want %s %s %s", got, c.status, c.provider, c.protects)
			}
		})
	}
}

func TestCollectHardwareSecurity_TPM(t *testing.T) {
	cases := []struct {
		name        string
		files       map[string]string
		dirs        []string
		wantStatus  string
		wantVersion string
	}{
		{"no TPM", nil, nil, "Unsupported", "None"},
		{"empty TPM class (#730)", nil, []string{"/sys/class/tpm"}, "Unsupported", "None"},
		{"TPM without a device node", map[string]string{"/sys/class/tpm/tpm0/tpm_version_major": "2\n"}, []string{"/sys/class/tpm/tpmrm0"}, "Disabled", "2.0"},
		{"TPM class unreadable", map[string]string{"/sys/class/tpm": "not a directory"}, nil, "Unknown", "Unknown"},
		{"TPM 1.2 major version", map[string]string{"/dev/tpm0": "", "/sys/class/tpm/tpm0/tpm_version_major": "1\n"}, nil, "Enabled", "1.2"},
		{"TPM major version", map[string]string{"/dev/tpm0": "", "/sys/class/tpm/tpm0/tpm_version_major": "2\n"}, nil, "Enabled", "2.0"},
		{"TPM 2.0 description", map[string]string{"/dev/tpm0": "", "/sys/class/tpm/tpm0/device/description": "TPM 2.0 Device\n"}, nil, "Enabled", "2.0"},
		{"TPM other description", map[string]string{"/dev/tpm0": "", "/sys/class/tpm/tpm0/device/description": "TPM 1.2 Device\n"}, nil, "Enabled", "1.2"},
		{"TPM without version info", map[string]string{"/dev/tpm0": ""}, nil, "Enabled", "Unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := stubLinuxSecurityRoot(t)
			stubLinuxSecurityCommands(t, nil)
			for p, content := range c.files {
				writeRootFile(t, root, p, content)
			}
			for _, d := range c.dirs {
				mkRootDir(t, root, d)
			}
			hw := collectHardwareSecurity()
			if hw.TPMStatus != c.wantStatus || hw.TPMVersion != c.wantVersion {
				t.Errorf("got status=%q version=%q, want %q %q", hw.TPMStatus, hw.TPMVersion, c.wantStatus, c.wantVersion)
			}
			if hw.SecureBootStatus != "unknown" || hw.SecureEnclaveStatus != "Unsupported" {
				t.Errorf("hw = %+v", hw)
			}
		})
	}
}

func TestCollectSecureBoot(t *testing.T) {
	cases := []struct {
		name string
		mok  *linuxCmdResult
		efi  []byte
		want string
	}{
		{"mokutil enabled", &linuxCmdResult{out: "SecureBoot enabled\n"}, nil, "enabled"},
		{"mokutil disabled", &linuxCmdResult{out: "SecureBoot disabled\nPlatform is in Setup Mode\n"}, nil, "disabled"},
		{"mokutil unclear, EFI var enabled", &linuxCmdResult{out: "EFI variables are not supported\n"}, []byte{6, 0, 0, 0, 1}, "enabled"},
		{"no mokutil, no EFI", nil, nil, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := stubLinuxSecurityRoot(t)
			cmds := map[string]linuxCmdResult{}
			if c.mok != nil {
				cmds["mokutil --sb-state"] = *c.mok
			}
			stubLinuxSecurityCommands(t, cmds)
			if c.efi != nil {
				writeRootFile(t, root, "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", string(c.efi))
			}
			if got := collectSecureBoot(); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestCollectIdentityAccessControl_Defaults(t *testing.T) {
	stubLinuxSecurityRoot(t)
	stubLinuxSecurityCommands(t, nil)
	ssh := collectSSHConfig()
	id := collectIdentityAccessControl(ssh)
	if id.SSHRootLogin != "Not installed" || id.SSHPasswordAuth != "Not installed" || id.SudoPrivilege != "Unknown" ||
		id.PendingSecurityPatches != nil || id.PatchComplianceStatus != "Unknown" {
		t.Errorf("id = %+v", id)
	}
	net := collectNetworkExposure(nil, ssh, nil)
	if net.SSHRootLoginStatus != "Not installed" || net.SSHPasswordAuthStatus != "Not installed" ||
		net.SSHKeyAuthStatus != "Not installed" {
		t.Errorf("net = %+v", net)
	}
}

func TestDetectSudoPrivilegeState(t *testing.T) {
	cases := map[string]string{
		"root:x:0:\nwheel:x:10:bob\n": "Configured",
		"root:x:0:\nusers:x:100:\n":   "Misconfigured",
		"sudo\n":                      "Misconfigured", // malformed line
	}
	for content, want := range cases {
		root := stubLinuxSecurityRoot(t)
		writeRootFile(t, root, "/etc/group", content)
		if got := detectSudoPrivilegeState(); got != want {
			t.Errorf("group %q: got %q, want %q", content, got, want)
		}
	}
}

func TestPendingSecurityPatchCount(t *testing.T) {
	const aptCheck = "/usr/lib/update-notifier/apt-check"
	const yumCmd = "yum check-update --security"
	cases := []struct {
		name  string
		files []string
		cmds  map[string]linuxCmdResult
		want  *int // nil: couldn't check
	}{
		{"no package manager", nil, nil, nil},
		// apt-check prints its "N;M" summary to stderr (no trailing newline)
		// and nothing to stdout; see issue #109.
		{"apt-check N;M on stderr", []string{aptCheck, "/usr/bin/apt-get"},
			map[string]linuxCmdResult{aptCheck: {stderr: "12;5"}}, shared.Int(5)},
		{"apt-check warning before N;M", []string{aptCheck},
			map[string]linuxCmdResult{aptCheck: {stderr: "/usr/lib/update-notifier/apt_check.py:9: " +
				"DeprecationWarning: deprecated\n  import apt_pkg\n12;5"}}, shared.Int(5)},
		{"apt-check error exit", []string{aptCheck},
			map[string]linuxCmdResult{aptCheck: {stderr: "E: Error: BrokenCount > 0", code: 255}}, nil},
		{"apt-check unparsable", []string{aptCheck}, map[string]linuxCmdResult{aptCheck: {stderr: "12;x"}}, nil},
		{"apt-check no separator", []string{aptCheck}, map[string]linuxCmdResult{aptCheck: cmdOK("")}, nil},
		{"apt-check fails", []string{aptCheck}, nil, nil},
		{"apt-get fails", []string{"/usr/bin/apt-get"}, nil, nil},
		{"yum updates available (exit 100)", []string{"/usr/bin/yum"},
			map[string]linuxCmdResult{yumCmd: {out: "kernel.x86_64  4.18.0-477  baseos-security\n", code: 100}}, shared.Int(1)},
		{"yum none (exit 0)", []string{"/usr/bin/yum"}, map[string]linuxCmdResult{yumCmd: cmdOK("\n")}, shared.Int(0)},
		{"yum error exit", []string{"/usr/bin/yum"},
			map[string]linuxCmdResult{yumCmd: {out: "kernel.x86_64 1-1 baseos-security\n", code: 1}}, nil},
		{"apt-get, nothing pending", []string{"/usr/bin/apt-get"},
			map[string]linuxCmdResult{"apt-get -s upgrade": cmdOK("0 upgraded, 0 newly installed\n")}, shared.Int(0)},
		{"yum exit 100 but no security line recognised", []string{"/usr/bin/yum"},
			map[string]linuxCmdResult{yumCmd: {out: "kernel.x86_64  5.14.0  baseos\n", code: 100}}, nil},
		{"yum not runnable", []string{"/usr/bin/yum"}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := stubLinuxSecurityRoot(t)
			for _, f := range c.files {
				writeRootFile(t, root, f, "")
			}
			stubLinuxSecurityCommands(t, c.cmds)
			if got := pendingSecurityPatchCount(); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
			// A failed check sends no count and Unknown; a real 0 is sent (#713).
			id := collectIdentityAccessControl(sshSettings{})
			wantStatus, wantKey := "Unknown", ""
			if c.want != nil {
				wantStatus, wantKey = "Compliant", fmt.Sprintf(`"pending_security_patches":%d`, *c.want)
				if *c.want > 0 {
					wantStatus = "Non-Compliant"
				}
			}
			data, err := json.Marshal(id)
			if err != nil {
				t.Fatal(err)
			}
			if id.PatchComplianceStatus != wantStatus || !strings.Contains(string(data), wantKey) ||
				strings.Contains(string(data), "pending_security_patches") != (c.want != nil) {
				t.Errorf("status %q, JSON %s; want %q with %q", id.PatchComplianceStatus, data, wantStatus, wantKey)
			}
		})
	}
}

func TestCollectUSBMassStorage(t *testing.T) {
	t.Run("module loaded", func(t *testing.T) {
		root := stubLinuxSecurityRoot(t)
		mkRootDir(t, root, "/sys/module/usb_storage")
		if got := collectUSBMassStorage(); got != "enabled" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("blacklisted", func(t *testing.T) {
		root := stubLinuxSecurityRoot(t)
		mkRootDir(t, root, "/etc/modprobe.d/subdir.conf") // directories are skipped
		writeRootFile(t, root, "/etc/modprobe.d/blacklist-usb.conf", "blacklist usb_storage\n")
		if got := collectUSBMassStorage(); got != "disabled" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("neither", func(t *testing.T) {
		stubLinuxSecurityRoot(t)
		if got := collectUSBMassStorage(); got != "unknown" {
			t.Errorf("got %q", got)
		}
	})
}

func TestCollectSELinux(t *testing.T) {
	cases := []struct {
		name    string
		enforce string
		sestat  string
		want    string
	}{
		{"enforce=1", "1\n", "", "enforcing"},
		{"enforce=0", "0\n", "", "permissive"},
		{"odd enforce falls back to sestatus", "2\n", "SELinux status: enabled\nCurrent mode: permissive\n", "permissive"},
		{"sestatus disabled", "", "SELinux status:                 disabled\n", "disabled"},
		{"sestatus unhelpful", "", "nothing useful\n", "unknown"},
		{"nothing available", "", "", "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := stubLinuxSecurityRoot(t)
			if c.enforce != "" {
				writeRootFile(t, root, "/sys/fs/selinux/enforce", c.enforce)
			}
			cmds := map[string]linuxCmdResult{}
			if c.sestat != "" {
				cmds["sestatus"] = cmdOK(c.sestat)
			}
			stubLinuxSecurityCommands(t, cmds)
			if got := collectSELinux(); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestCollectAppArmor(t *testing.T) {
	stubLinuxSecurityRoot(t)
	stubLinuxSecurityCommands(t, nil)
	if collectAppArmor() {
		t.Error("AppArmor reported without securityfs or aa-status")
	}
	stubLinuxSecurityCommands(t, map[string]linuxCmdResult{"aa-status --enabled": cmdOK("")})
	if !collectAppArmor() {
		t.Error("AppArmor not reported when aa-status --enabled succeeds")
	}
}

func TestCollectKernelLockdown(t *testing.T) {
	cases := map[string]string{
		"[none] integrity confidentiality\n": "none",
		"none integrity [confidentiality]\n": "confidentiality",
		"none integrity confidentiality\n":   "unknown",
	}
	for content, want := range cases {
		root := stubLinuxSecurityRoot(t)
		writeRootFile(t, root, "/sys/kernel/security/lockdown", content)
		if got := collectKernelLockdown(); got != want {
			t.Errorf("lockdown %q: got %q, want %q", content, got, want)
		}
	}
	stubLinuxSecurityRoot(t)
	if got := collectKernelLockdown(); got != "unknown" {
		t.Errorf("missing lockdown file: got %q", got)
	}
}

func TestSSHRootLoginState_KeyOnlyValues(t *testing.T) {
	for _, v := range []string{"forced-commands-only", "without-password", "prohibit-password", "no"} {
		root, _, _ := parseSSHConfigData("PermitRootLogin " + v + "\n")
		if root != "Disabled" {
			t.Errorf("%s: got %q, want Disabled", v, root)
		}
	}
	if root, _, _ := parseSSHConfigData("PermitRootLogin maybe\n"); root != "Unknown" {
		t.Errorf("unrecognised value: got %q, want Unknown", root)
	}
}

func TestCollectSSHConfig(t *testing.T) {
	const ubuntuDefault = "Include /etc/ssh/sshd_config.d/*.conf\n" +
		"#PermitRootLogin prohibit-password\n#PubkeyAuthentication yes\n" +
		"KbdInteractiveAuthentication no\nUsePAM yes\n"
	cases := []struct {
		name  string
		files map[string]string
		want  sshSettings
		cmds  map[string]linuxCmdResult
	}{
		{"no sshd binary or config", nil, sshSettings{"Not installed", "Not installed", "Not installed"}, nil},
		{
			"no sshd at the standard paths, but the unit is active",
			nil,
			sshSettings{"Unknown", "Unknown", "Unknown"},
			map[string]linuxCmdResult{"systemctl is-active sshd": {out: "active\n"}},
		},
		{
			"quoted Include",
			map[string]string{
				"/etc/ssh/sshd_config":                 "Include \"/etc/ssh/sshd_config.d/*.conf\"\n",
				"/etc/ssh/sshd_config.d/50-local.conf": "PasswordAuthentication no\n",
			},
			sshSettings{"Disabled", "Disabled", "Enabled"},
			nil,
		},
		{
			"Include outside /etc/ssh is skipped",
			map[string]string{
				"/etc/ssh/sshd_config": "Include /tmp/evil.conf ../../tmp/evil.conf\n",
				"/tmp/evil.conf":       "PasswordAuthentication no\nPermitRootLogin yes\n",
			},
			sshSettings{"Disabled", "Enabled", "Enabled"},
			nil,
		},
		{"binary but unreadable config", map[string]string{"/usr/sbin/sshd": ""}, sshSettings{"Unknown", "Unknown", "Unknown"}, nil},
		{
			"Ubuntu default, commented-only",
			map[string]string{"/etc/ssh/sshd_config": ubuntuDefault},
			sshSettings{"Disabled", "Enabled", "Enabled"},
			nil,
		},
		{
			"cloud-init drop-in disables passwords",
			map[string]string{
				"/etc/ssh/sshd_config":                       ubuntuDefault,
				"/etc/ssh/sshd_config.d/50-cloud-init.conf":  "PasswordAuthentication no\n",
				"/etc/ssh/sshd_config.d/60-other.conf":       "PasswordAuthentication yes\nPermitRootLogin yes\n",
				"/etc/ssh/sshd_config.d/ignored.conf.backup": "PubkeyAuthentication no\n",
			},
			sshSettings{"Enabled", "Disabled", "Enabled"},
			nil,
		},
		{
			"relative Include and Match in included file",
			map[string]string{
				"/etc/ssh/sshd_config":   "Include extra.conf\nPubkeyAuthentication no\n",
				"/etc/ssh/extra.conf":    "Match User bob\nPasswordAuthentication no\n",
				"/usr/sbin/sshd":         "",
				"/etc/ssh/unrelated.txt": "PermitRootLogin yes\n",
			},
			sshSettings{"Disabled", "Enabled", "Disabled"},
			nil,
		},
		{
			"Include loop terminates",
			map[string]string{"/etc/ssh/sshd_config": "Include sshd_config\nPasswordAuthentication no\n"},
			sshSettings{"Disabled", "Disabled", "Enabled"},
			nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := stubLinuxSecurityRoot(t)
			stubLinuxSecurityCommands(t, c.cmds)
			for p, content := range c.files {
				writeRootFile(t, root, p, content)
			}
			if got := collectSSHConfig(); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestCollectSSHConfig_SSHDTestWins: when `sshd -T` succeeds its effective
// config is reported, not the config file's.
func TestCollectSSHConfig_SSHDTestWins(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	stubLinuxSecurityCommands(t, nil)
	writeRootFile(t, root, "/usr/sbin/sshd", "")
	writeRootFile(t, root, "/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n")
	orig := runSSHDTest
	t.Cleanup(func() { runSSHDTest = orig })
	runSSHDTest = func() (string, error) {
		return "port 22\npermitrootlogin yes\npubkeyauthentication no\npasswordauthentication yes\n", nil
	}
	if got, want := collectSSHConfig(), (sshSettings{"Enabled", "Enabled", "Disabled"}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	runSSHDTest = func() (string, error) { return "port 22\n", nil } // incomplete: fall back to the file
	if got, want := collectSSHConfig(), (sshSettings{"Disabled", "Disabled", "Enabled"}); got != want {
		t.Errorf("incomplete sshd -T: got %+v, want %+v", got, want)
	}
}

// With every command and file unreadable, nothing may be sent as a definite
// answer (#714, #734).
func TestCollectSecurity_EverythingFails(t *testing.T) {
	root := stubLinuxSecurityRoot(t)
	// A file where a directory belongs: the read fails, rather than finding nothing.
	writeRootFile(t, root, "/sys/class/tpm", "")
	stubLinuxSecurityCommands(t, nil)
	info := collectSecurity()
	for field, got := range map[string]string{
		"encryption_status":   info.DeviceEncryption.EncryptionStatus,
		"encryption_provider": info.DeviceEncryption.EncryptionProvider,
		"protection_status":   info.DeviceEncryption.ProtectionStatus,
		"recovery_key_backup": info.DeviceEncryption.RecoveryKeyBackupStatus,
		"tpm_status":          info.HardwareSecurity.TPMStatus,
		"tpm_version":         info.HardwareSecurity.TPMVersion,
		"secure_boot_status":  info.HardwareSecurity.SecureBootStatus,
		"secure_boot_enabled": info.SecureBootEnabled,
		"patch_compliance":    info.IdentityAccessControl.PatchComplianceStatus,
		"sudo_privilege":      info.IdentityAccessControl.SudoPrivilege,
		"firewall_state":      info.FirewallSecurity.FirewallState,
		"usb_mass_storage":    info.USBMassStorageEnabled,
		"se_linux_mode":       info.CoreIsolation.SELinuxMode,
		"kernel_lockdown":     info.CoreIsolation.KernelLockdown,
		"hardware_controls":   info.PostureSummary.HardwareSecurityControls,
	} {
		if !strings.EqualFold(got, "Unknown") {
			t.Errorf("%s = %q, want Unknown", field, got)
		}
	}
	if info.FirewallEnabled != nil || info.IdentityAccessControl.PendingSecurityPatches != nil ||
		info.ScreenLock != nil || info.TimeSync != nil || info.RemoteAccess != nil || info.Backup != nil ||
		info.ApplicationControl != nil || info.AuditLogging != nil || info.Patching != nil {
		t.Errorf("unread values sent: %+v", info)
	}
	if len(info.AntivirusProducts) != 0 || len(info.EDRXDRDetection.Agents) != 0 {
		t.Errorf("AV = %+v, EDR = %+v; want none", info.AntivirusProducts, info.EDRXDRDetection.Agents)
	}
}

// A Docker host with a default deny, through the collector: the published
// port is open and listed, the host's own ports are blocked, and the on/off
// state is what it was before the rules were evaluated (#749, #750).
func TestCollectSecurity_DockerPublishedPort(t *testing.T) {
	stubLinuxSecurityRoot(t)
	old := listInterfaces
	t.Cleanup(func() { listInterfaces = old })
	listInterfaces = func() ([]netInterface, error) {
		return []netInterface{testIface("eth0", "172.17.0.2/16"), testIface("docker0", "172.18.0.1/16")}, nil
	}
	stubLinuxSecurityCommands(t, map[string]linuxCmdResult{
		"iptables -S":    cmdOK("-P INPUT DROP\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"),
		"iptables-save":  cmdOK(savedFile(t, "docker-v4.save")),
		"ip6tables-save": cmdOK(savedFile(t, "docker-v6.save")),
	})
	stubMissingTools("nft", "ufw", "firewall-cmd")

	info := collectSecurity()

	if fwOn(info.FirewallEnabled) != "true" {
		t.Errorf("firewall = %v", fwOn(info.FirewallEnabled))
	}
	i := slices.IndexFunc(info.ListeningPorts, func(p shared.ListeningPort) bool { return p.PublishedBy == "docker" && p.Port == 8080 })
	if i < 0 {
		t.Fatalf("the published port isn't listed: %+v", info.ListeningPorts)
	}
	if e := info.ListeningPorts[i].Exposure; e == nil || e.IPv4 == nil || e.IPv4.Firewall != firewallAllowed || e.IPv4.RemoteScope != remoteAny {
		t.Errorf("published port: %+v", e)
	}
	fw := linuxFirewallWithRules()
	r := linuxFirewallCheck(fw, nil)(shared.ListeningPort{Protocol: "tcp", Port: 22, Address: "0.0.0.0"})
	if r.verdict != firewallBlocked {
		t.Errorf("the host's own port: %s", verdictText(&r))
	}
}
