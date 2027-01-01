# Changelog

All notable changes to SentinelGo are documented in this file. Each release's
section is published as its GitHub release notes.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Fixes for vulnerabilities are listed under **Security**, with their CVE or GHSA
identifier when one has been published.

To add an entry, see [Changelog entries](CONTRIBUTING.md#changelog-entries) in
the contributing guide. History before v2.1.17 is not recorded here.

## [Unreleased]

## [v6.1.0] - 2027-01-01

### Added

- Inventory: every listening port that isn't on loopback now carries its firewall verdict for IPv4 and for IPv6 (`exposure` in `listening_ports`), with the reason when it's unknown. `risky_services` uses the family that exposes the service more. Network ports are listed before loopback ones, so the 200-port limit drops loopback ports first (#750).

### Changed

- Linux: nftables rules, including sets and verdict maps, now count in the firewall verdict for a port. This needs an `nft` with JSON support; without it the verdict stays `unknown` (#747).
- Linux: without the `nft` command, a port's firewall verdict follows ufw or firewalld when one is on. With neither on, a host that uses nftables gets `unknown` instead of `disabled` (#747).
- macOS: interfaces that `pf` is told to skip count as open, and a `quick` rule that can't be fully evaluated gives `unknown` instead of a later rule's answer (#752).
- Linux: the firewall verdict for a port now follows the `iptables` and `ip6tables` rules in force, for IPv4 and IPv6 separately, instead of `unknown` on hosts without ufw or firewalld. A port that is only open over IPv6 is no longer reported `blocked`. **Compliance results may change after the update**, because verdicts that used to be unknown or wrong are now known (#748).
- Windows: firewall verdicts are worked out for IPv4 and IPv6 separately, match programs by their full path, and understand the RPC, RPC endpoint mapper and mDNS port keywords, so port 135 is no longer reported `blocked` when it's open. Rules for Store apps or for certain users and computers no longer count as open to everyone. With Windows Firewall off and another firewall active, the verdict is `unknown` (#751).
- macOS: firewall verdicts now follow the Application Firewall's entry for the listening app, its automatic allows for signed software, and the `pf` packet filter rules, instead of always being `unknown` while the firewall is on (#752).

### Fixed

- Linux: a port that Docker publishes past the host firewall is no longer reported `blocked`. Its verdict follows the forwarding rules, `DOCKER-USER` included, it is listed even when no process listens on it, and it is marked `published_by: docker` (#749).

## [v6.0.3] - 2027-01-01

### Added

- macOS: when the release has the Endpoint Security provisioning profile, the full build's package installs the agent as `/opt/sentinelgo/SentinelGo.app` and removes the old `/opt/sentinelgo/sentinelgo`. Each release also publishes `sentinelgo-darwin-amd64-app` and `sentinelgo-darwin-arm64-app`, which Macs running from the bundle update to. The read-only build, and releases without the profile, keep the bare binary (#693).
- macOS: with the agent running from `SentinelGo.app`, an Endpoint Security client can hold copies onto removable drives and network shares until they are judged by their source, and refuse those a block policy matches, like the Linux hook. For now it runs only where the local switch file `dlp-endpoint-security` asks for it: `observe` (the default) blocks nothing and reports how many copies it would have blocked and how long answers took, `enforce` blocks. `files.blocking` reports its state, with a new `channels` field on every OS (#694).
- Packages: the console can set how often the package inventory is collected (`packages_sync_interval`, 15 minutes to 24 hours). Without the setting it stays at 6 hours (#721).
- Inventory: after the server rejects an upload, the next one reports when that happened and the error code (`last_rejected_upload`), so the console can show that data is missing (#723).
- Browser extensions from Chromium, Vivaldi, Arc, Comet, LibreWolf and Waterfox are reported, on the systems each one runs on. (#737)
- The package inventory includes packages run with `npx` and `uvx`, which is how most MCP servers are started. They are marked as downloaded rather than installed. (#738)
- The package inventory includes the extensions installed in VS Code, Cursor, Windsurf and VSCodium, once the server accepts them. (#739)
- The agent can report the MCP servers set up in Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Copilot, Cline, Gemini CLI and Codex: the name, how it is started, the package and version, and the host of a remote one. Tokens, environment values, headers and arguments are never read into the report. Off until an administrator turns it on. (#740)
- The agent can report the skills installed for AI coding tools and where they came from, never what is in them. Off until an administrator turns it on. (#741)

### Changed

- YARA: the scan engine is go-yara 0.14.0. Rules can now count other rules by name, such as `2 of (rule_a, rule_b)`. Counting rules by a wildcard (`1 of (name_*)`) isn't supported, and such a rule is skipped (#707).
- **Compliance results may change.** A check the agent couldn't carry out is now reported as `Unknown` instead of a pass or a fail. This affects OS updates (patch compliance, missing and pending patch counts, Rapid Security Responses), disk encryption, TPM, Secure Enclave, Touch ID, Bootstrap Token, Secure Token, User Account Control and antivirus protection. `Unknown` means the state couldn't be checked, not that the device failed. A device whose update check fails no longer shows as compliant with 0 missing updates (#713, #714, #717).

### Fixed

- macOS: installing the read-only package, or running `install.sh`, on a Mac that has the full build's `SentinelGo.app` now runs the binary just installed and removes the bundle. Before, `sentinelgo -install` registered the bundle's full build again (#693).
- A firewall state the agent can't read is now reported as unknown instead of off: `firewall_state` is `Unknown` and `firewall_enabled` is left out. On Windows, the agent falls back to a second source when `netsh` fails. A Linux host with no firewall still reports off (#711).
- A failed operating system update check is reported as `Unknown`, and the missing and pending patch counts are left out. Before, it was reported as compliant with 0 missing updates (#713).
- Security settings the agent couldn't read are reported as `Unknown` or left out, on Windows, macOS and Linux. Before, a failed read was reported as disabled, unencrypted or not present (#714).
- Linux: the firewall is reported as on when iptables or nftables rules filter incoming traffic, also when `ufw` is installed but inactive (#715).
- Free disk space is now right on disks with several volumes and on Linux. Windows adds up every volume with a drive letter instead of reporting only the first. Linux adds up every mounted file system on the disk and no longer counts the space reserved for root as used (#716).
- macOS: XProtect, XProtect Remediator and the Malware Removal Tool are reported with their version and the date it was installed. They are no longer reported as running or as having found nothing, because macOS doesn't say. Gatekeeper is no longer listed as an antivirus; it stays under application control (#717).
- macOS: the Secure Token status is that of the user signed in at the screen instead of root's, and `Unknown` at the login window (#717).
- macOS: the network adapter speed and the Wi-Fi details (signal, band and, where macOS shows it, the network name) are reported again. The tools they were read from no longer provide them (#717).
- Linux: an installed antivirus or EDR service that is stopped is reported as stopped instead of missing from the report (#718).
- Windows: the time and type of the last Microsoft Defender scan are reported. They were always `Unknown` (#719).
- Inventory: a device where nothing changed no longer uploads on every cycle. Free disk space is compared in steps of 1 GB (or 1% of the disk), and short-lived ports, Wi-Fi signal and link rate, CPU clock speed, clock offset and similar moving values no longer count as a change. Uploads still carry the exact values, and an unchanged inventory is still sent every hour (#720).
- Services on Linux: the list is compared in a fixed order, so an unchanged list is no longer uploaded again (#720).
- Inventory: the domain name, battery condition and chassis type are sent as empty when the device no longer has one, so the console can clear them. A value that couldn't be read is left out and the console keeps the last one (#722).
- Inventory: a device in no domain no longer reports its host name as its FQDN, a Mac without a battery no longer reports "Charging", and a MacBook running on battery no longer reports "No Battery" (#722).
- Windows: time synchronization is reported as on only when the clock was synchronized in the last 7 days, and the time of the last synchronization is reported. Before, the configured type was enough (#724).
- Linux: USB storage blocked with the `usb-storage` spelling or with `install usb-storage /bin/true` is reported as disabled (#725).
- Windows: Microsoft Defender for Endpoint is listed only on a device that is onboarded to it. The onboarding state is reported in `mde_onboarding_state` (#726).
- Windows: battery details no longer disappear when Windows denies one battery query. Only the details from that query are left out (#727).
- Linux and macOS: a changed time zone shows in the next inventory upload, without restarting the agent (#728).
- Encryption: a BitLocker volume that is still encrypting, or a Linux device with only some volumes encrypted, is reported as `Partially Encrypted`. The recovery key is reported as backed up only when the agent knows it is; a key that exists on the device is `Unknown`. Linux also lists which devices are encrypted (#729).
- Linux: a device without a TPM is reported as having none instead of a disabled one, and the TPM version is `Unknown` when it can't be read (#730).
- Windows: network adapter speed is reported instead of 0, the graphics built into AMD processors is reported as integrated, and with several monitors each one has its own (recommended) resolution (#731).
- Whether an IPv4 address came from DHCP is now read on every platform, and left out when the agent can't tell. It was always reported as not from DHCP (#731).
- The hostname is no longer reported as the hardware model when the model can't be read. ARM boards such as the Raspberry Pi now report their model (#732).
- Services: the executable is reported on Windows, macOS and Linux, and on Linux also the process ID and the account the service runs as (#733).
- Services on Linux: when `systemctl` can't list the running services, nothing is sent, instead of a list showing every service as stopped (#734).
- **Firefox add-ons are reported.** The agent only looked for unpacked add-ons, while Firefox normally keeps them as packed files, so most were missed. It now reads each profile's add-on list, and also finds Firefox installed from Snap or Flatpak on Linux. (#737)
- Linux: on Ubuntu 26.04, copying a file onto a monitored drive or share with `cp` or `mv` is now refused when a block policy matches it. The agent didn't recognise the two commands under the names Ubuntu now gives them (`gnucp`, `gnumv`), so the copy went through and was judged only after the write (#743).

## [v6.0.2] - 2026-12-24

### Added

- Self-service enrollment now asks the signed-in user first. Before a console download's code (file name, signature tag or a code typed into the MSI) is used, the agent asks "Connect this device to <console>?", naming the organization the broker verified. **Don't connect** deletes the code and leaves the agent unenrolled; with no answer, it asks again later. Admin channels (MSI properties, the policy key, managed preferences, the Linux admin file) never ask. (#631)
- macOS: the full agent can run from `/opt/sentinelgo/SentinelGo.app`, the bundle that will
  carry the Endpoint Security entitlement (#693). From the bundle, auto-update installs the
  bundle-signed binary of each release and keeps the bundle intact; if that binary doesn't fit
  the installed bundle, it installs the release's plain binary instead, so updates never stop.
  Installing the bundle removes the old `/opt/sentinelgo/sentinelgo`. The device's MDM
  inventory reports the layout (`bundle` or `bare`), whether the bundle's signature verifies
  and when its provisioning profile expires. The read-only build stays a plain binary.

### Fixed

- `install.bat` and `install.sh` install the read-only binary without `--readonly` when it is the only SentinelGo binary next to them, as in the console's read-only download. Double-clicking `install.bat` in that download used to stop with "Required binary not found: sentinelgo-windows-amd64.exe". With both binaries present the full one is still the default (#697).

## [v6.0.1] - 2026-12-17

### Changed

- YARA: the engine is go-yara v0.12.0 (was v0.11.1), and the status reports `engine_version` `0.12.0` (#659).
- At start, the agent now sends its hardware/OS, software and services inventory first, in parallel, before its other startup work. A new device shows up in the console within seconds instead of after a random delay of up to about 5 minutes, and the update health check no longer depends on that delay (#673).
- The auto-update check no longer runs a second time, with a random 0–5 minute wait, at start; the startup update check covers it, and now keeps trying for up to 10 minutes when the device starts offline (#674).
- The startup update check waits until the first inventory is accepted (at most 2 minutes), so applying an update no longer restarts the agent before that inventory is sent (#675).
- The hardware/OS inventory runs its collectors four at a time instead of one after another (on a Windows test machine, 48 s instead of 71 s), logs the slowest ones on each run, and `sentinelgo -debug-dump` shows each collector's time under `osinfo_timings`. The upload now has its own time limit instead of sharing the collection's 90 seconds (#677).
- On Windows, the security checks of an inventory run at the same time, and the Windows Update search for missing updates is reused for up to an hour, so collecting the security posture takes about 10–12 s instead of 35–50 s on a test machine. `-debug-dump` lists each check's time under `security_timings` (#680).
- On macOS and Linux, the security checks of an inventory also run at the same time, and `-debug-dump` lists each check's time under `security_timings`, as on Windows. The Software Update list (macOS) and the pending security patch query (Linux) are timed as checks of their own (#682).

### Fixed

- Windows: Controlled folder access turned on now reports on. It is read from `Get-MpPreference`, and a new `controlled_folder_access_mode` reports off, block, audit, block_disk or audit_disk (#649).
- Windows: SmartScreen turned on in Windows Security, by Group Policy or by Windows MDM now reports on, following Windows' precedence. When nothing is set, `smart_screen_enabled` is left out (unknown) instead of reported off (#650).
- Windows: the ASR rule count covers Intune and local rules and counts only rules in Block mode; new `asr_rules_audit_count` and `asr_rules_warn_count` report the others (#651).
- Linux: ClamAV run as the `clamd@scan` unit (Fedora, RHEL and other EPEL-based systems) is now detected as antivirus, so the antivirus check passes there (#652).
- USB storage blocked by Windows MDM or Group Policy (removable storage "Deny all access") now reports `usb_mass_storage_enabled: "disabled"`, as does a Mac blocked by the console's `usb-storage-disable` script (#653).
- Windows: UAC set to **Never notify** now reports `uac_status: "Disabled"`. That setting leaves UAC technically on but lets admin apps elevate without a prompt (#654).
- Windows: a user who sets up a Windows Hello PIN, face or fingerprint now reports `windows_hello_status: "Enabled"` without a Windows Hello for Business policy. A policy that turns Hello off still reports `Disabled`, and `Unknown` is reported when the agent can't read the credentials (#655).
- Windows: VBS, memory integrity and Credential Guard are now reported from what is running (`Win32_DeviceGuard`). Before, the agent read registry keys that the Windows Security memory integrity switch, `LsaCfgFlags` and default-on Credential Guard never set. Turning on memory integrity now passes the memory integrity check. The registry is still read when the query isn't available (#656).
- A panic in a hardware/OS inventory collector no longer crashes the agent, whether the inventory runs on its schedule or from the console's sync-inventory command; that collector's fields are left empty and the rest are still sent (#677).

### Security

- Built with Go 1.27.5, which fixes standard library vulnerabilities in `net/http`, `mime/multipart` and `encoding/json` that the agent reaches (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052) (#662).

## [v6.0.0] - 2026-12-10

### Added

- File DLP upload inspection: uploads to listed sites that couldn't be inspected are now sent as events when the server asks for them (`uploads.inspection.uninspectable_events`): an app that refused the inspection certificate (`uninspectable:tls_untrusted`) or a WebSocket connection (`uninspectable:websocket`), with the host only, `monitored` and `low`. Repeats of a host and reason fold into one event per 5 minutes with a repeat count. Until now they were only counted in the device's status (#527).
- Linux: `os_information` now carries the `/etc/os-release` `ID`, `ID_LIKE` and `VERSION_ID` as `os_release_id`, `os_release_id_like` and `os_release_version_id`, so the console can match every distro to its release cycle. `os_name`, `os_version` (still the kernel) and `os_service_pack` are unchanged (#608).
- Inventory reports `serial_source` (where the device serial came from, e.g. `bios`, `dmi_product`, `sp_hardware`, or `hostname` when the device has none) and the SMBIOS `asset_tag` (Windows and Linux; empty for placeholders such as "No Asset Tag"), and flags monitor serials that are stand-ins (a hash or the laptop's serial) with `serial_synthetic: true`. The device serial now skips more firmware placeholders, such as all zeros (#610)
- Inventory reports the motherboard (`board`: manufacturer, product, serial; Windows and Linux) and the internal batteries (`batteries`: manufacturer, serial, chemistry, design and full-charge capacity, cycle count; `[]` on a machine without one), a serial for Windows USB devices that have one, NVIDIA GPU serials (from `nvidia-smi`) and a GPU's PCI `subsystem_id` where Windows or Linux report it. A Bluetooth device's address is now sent as `mac_address` instead of `serial_number` (Linux and macOS) (#611)
- A package downloaded from the console enrolls on double-click: `sentinelgo enroll -from-installer` (run by the MSI when no `ENROLLMENT_TOKEN` is given, and by the pkg's postinstall) reads the single-use code and the console's address from a tag in the MSI's Authenticode signature, or from the file name `SentinelGo-<console host>_<code>.msi|pkg`, and the agent gets the API address from the console's `/.well-known/sentinelgo-enroll`. MSI properties and managed preferences still take precedence, a tag never changes an enrolled agent's server, and `config.json` records `enrolled_via` and `console_url` (#612)
- Windows: the agent enrolls from the policy registry key `HKLM\SOFTWARE\Policies\SentinelGo` (`EnrollmentToken`, and `ConsoleURL` or `ServerURL` and `AnonKey`), which Intune or Group Policy can set before or after install; an ADMX/ADML template ships in `installer/admx`. An agent installed without a token now waits for one instead of stopping (#613).
- Windows MSI: a double-clicked install with no enrollment token, policy key or console file name asks for an enrollment code (a pasted `https://<console>#<code>`, or a code and the console's address); `sentinelgo enroll -code` saves one from the command line (#613).
- Generic Linux packages (`sentinelgo[-readonly]-linux-{amd64,arm64}.{deb,rpm}`) that install the agent as a systemd service on any device, with token enrollment on first start. The token comes from the installer's environment (`SENTINELGO_ENROLLMENT_TOKEN` with `SENTINELGO_CONSOLE_URL`) or from a root-only `/etc/sentinelgo/enrollment.json` written by configuration management. The agent sends an app-specific ID derived from `/etc/machine-id` and the SMBIOS UUID, so the backend can tell devices apart. `sentinelgo enroll -token` now takes `-console` instead of `-server-url` and `-anon-key`. Linux enrollment needs a backend that accepts Linux devices (Compliance-OS#1391). (#627)
- `sentinelgo enroll -from-file PATH` saves the enrollment token in a file in `enrollment.json`'s format (the token, and the API URL and key or the console). `install.sh` and `install.bat` use it for an `enrollment.json` next to them, then delete it, so a console download can carry a single-use token instead of the device's credentials (Compliance-OS#1407) (#639)

### Changed

- Some devices report a different `serial_number` after upgrading: on Linux the agent now asks `dmidecode` for the system serial before falling back to `/etc/machine-id`, and on every OS it skips more firmware placeholders (such as all zeros). A Bluetooth device's address moved from `serial_number` to `mac_address` (Linux and macOS). Anything that matches devices or peripherals on these values should expect the change (#610, #611)
- A double-clicked MSI named like a console download shows its file name, which holds the console's address, and asks before installing. A reinstall over an existing agent config skips the enrollment dialogs. Command approval prompts name the console that asks, on every platform (#623 review, #625)
- Windows: the agent's data folder moves from `C:\SentinelGo\.sentinelgo` to `C:\Program Files\SentinelGo\.sentinelgo`, where standard users can't create files before an install. An upgraded agent copies what it needs on its first start and removes the old folder once it is healthy and no self-update waits for its check. Services registered with the old `-config` path keep working. `install.bat` installs to `Program Files` and no longer deletes the data folder on reinstall (#636)

### Fixed

- File DLP upload inspection: turning inspection off, or stopping the agent, could hang for good when it landed on the proxy's 10-second health check (#527).
- Windows file DLP: a scan worker killed twice (a failed scan and a shutdown at once, say) no longer closes handles a newer worker may have reused, which could fail that worker's scans.
- An old `config.json` is kept while a self-update still waits for its health check, so a rollback to the previous version still finds the agent's identity (#623)
- An enrollment token file or upload-inspection CA key that can no longer be decrypted (the OS key was reset after a re-image, a cloned image or a container restart) no longer blocks enrollment from managed settings or turns upload inspection off for good: the CA is recreated (#623)
- `install.sh` and `install.bat` no longer stop on a stale or malformed `enrollment.json` when the agent is already enrolled, and `install.sh update` saves a token file it finds. Saving the agent's state no longer holds up token reads while the OS encrypts it, and on Linux and macOS the state survives a power loss right after it is saved (#623)
- Windows notifications use the icon in `C:\Program Files\SentinelGo`, and YARA scans no longer skip `C:\SentinelGo`, which any user can create (#623)
- macOS: a failed `enroll -from-installer` step no longer aborts the package's postinstall, which used to leave the device with no running agent (#623 review)
- Enrollment: a policy key or code that sets a console URL together with a server URL or API key is refused instead of silently ignoring the console; a bad optional value in the policy key without a token no longer blocks a code saved from the installer; a signature tag that isn't one JSON object is an error; console paths are compared case-sensitively; and errors no longer show the installer's file name, which can carry the code (#623)
- MSI: the installer's signature tag or file name isn't read when the Windows policy key holds a token, so an unusable tag can't fail an install the policy enrolls (#623)
- The MSI signature reader rejects damaged or truncated packages with an error instead of crashing, hanging or allocating without bound, and reads signatures of 64 KiB or more (#623)
- DLP: uninspectable-upload events to different hosts or for different reasons no longer merge in the event queue, a merged batch keeps its whole count, reporting no longer waits on the event queue's database, turning the flag off stops events at once, and a host dropped from the list and back can't send a second event within 5 minutes (#623)
- Inventory: a battery list that couldn't be read is omitted instead of sent as `[]` (Linux and Windows); an EDID-hash monitor serial is always flagged `serial_synthetic` (Linux); and GPUs in different PCI domains keep their own serials and subsystem ids (Linux) (#623)
- Switching between the full and read-only `.rpm` packages (`dnf swap`, `rpm -U`) no longer leaves the device without the agent's service (#623)
- An MSI upgrade or a macOS pkg no longer fails when the existing `config.json` can't be read: the installer's enrollment code is skipped, as it is for a configured agent (#623)
- A console address with the default port (`https://console:443`) now passes broker attestation (#623)
- `apt purge` also removes `/etc/sentinelgo` and its enrollment token file (#623)
- DLP: uploads the proxy couldn't inspect are no longer counted as monitored uploads in the file channels' summary (#623)
- The consent prompt shows "Requested: <time>" with its space again (#623)
- `install.bat` uses a `config.json` bundled with a console download even when the device already has an agent, as the console's .deb and MSI do: each download rotates the agent's secret, so keeping the old state left the agent unable to sign in. While an older install's `C:\SentinelGo\.sentinelgo\config.json` exists, the new file goes there, because the agent imports from that folder first (#639)
- `install.sh` installs a bundled `config.json` readable by root only (it was world-readable until the agent imported it), and `install.sh fix-service` no longer writes a default `config.json` that the agent would import over its settings (#639)
- The agent refuses to seal data over 1 MiB (systemd-creds' own limit) and to open a sealed blob over its size bound, so a size computation can't overflow (CodeQL) (#639)
- `sentinelgo -enable-auto-update` no longer fails on an agent that hasn't enrolled yet, which stopped `install.sh` when it installed with an enrollment token. Auto-update is on by default and enrollment keeps it (#639)

### Security

- Windows: the agent ignores an `enrollment.json` that isn't owned by SYSTEM, the Administrators group or an administrator's account, or that anyone else can write. A standard user can create `C:\SentinelGo` before the install, and a token file they put there could have enrolled the agent with their own server, bypassing broker attestation. An ignored file no longer blocks the policy key, and an installer code replaces it (#623)
- Windows: the agent writes `enrollment.json` and its saved settings under a new random name, admin-only from the moment the file exists, then renames it into place. Before, an `enrollment.json.tmp` that a standard user created and kept open was reused, and that handle could rewrite the saved token's server after the file was secured (#623 review)
- Windows: `config.json` gets the same owner and access check as `enrollment.json`. One that fails it, such as a file a standard user left in a `C:\SentinelGo` they created before the install, is moved to `config.json.untrusted-<time>`. The agent then starts unconfigured, so the installer's token or code enrolls it. The emergency log, and the Event Log when the service moves the file, record it. Other files in the folder aren't checked yet (#623 review)
- Windows: once installed, the agent restricts the policy key `HKLM\SOFTWARE\Policies\SentinelGo` to SYSTEM and administrators, so standard users can't copy its enrollment token. The ADMX help and INSTALLATION.md ask for a short-lived token limited to the targeted devices (#623)
- MSI: an installer whose signature tag names a different console from its file name, which the setup dialog shows, fails instead of enrolling with the tag's console. The agent reads a console from the file name only when it starts with `SentinelGo-` in exactly that case, as the dialog matches it. Every such file therefore shows the dialog, and the generic `sentinelgo-windows-amd64.msi` never does, even in a folder whose path has a `_` (#623)
- A scan worker that is being stopped can no longer be handed a file through a stale process handle (Windows) (#623)
- URLs written without a scheme, such as `user:pass@host`, no longer log their credentials (#623)
- Windows: the agent uses the pre-#636 data folder `C:\SentinelGo\.sentinelgo` only while it still migrates an older install, and only if that folder and `C:\SentinelGo` are plain folders (not links or junctions) that SYSTEM or an administrator owns and no one else can write. Once the migration is done, or when there was no old folder, it never reads that folder again. Any user can create it now that the agent's data lives under Program Files, and a self-update marker planted there could have had the service run a program as SYSTEM (#623)
- The self-update watchdog and health check act only on a marker that SYSTEM or an administrator wrote, whose watchdog is the copy next to the agent and whose health and rollback files sit next to the marker (#623)
- `install.bat` writes a console download's `config.json` only to the new, admin-only data folder, never to `C:\SentinelGo\.sentinelgo`, and registers the service with a quoted path (#623)
- Removing the `.deb` or `.rpm` with uninstall protection on needs the device's uninstall token (`SENTINELGO_UNINSTALL_TOKEN`), as the MSI does; without it the package and the agent stay (#623)
- Windows: `sentinelgo -status` and `-stop` no longer treat `C:\SentinelGo\sentinelgo.exe` as an installed agent, so they never run a program a standard user placed there. Any user can create that folder now that the agent lives under Program Files (#623)
- Windows: the agent no longer looks for `nvidia-smi` or `shutdown` at Unix paths such as `\usr\bin`, which name folders on the system drive that a standard user can create on Windows Server (#623)
- The enrollment line in the system log leaves credentials, query and fragment out of the server and console URLs (#623)
- Self-service enrollment (an installer's file name or signature tag, or a typed code) now works only with a console that a broker verified. The console serves a short-lived attestation, signed by the broker, in its discovery document. The agent checks it against the broker root keys compiled into official builds, so a renamed genuine installer can no longer enroll a device with someone else's console. Admin channels (MSI properties, the policy key, managed preferences, the Linux admin file) need no broker. `scripts/broker` makes the root and intermediate keys and writes a build's roots. `config.json` records the verified organization as `console_org`. (#632)
- The agent keeps its identity, credentials, backend and settings only in `agent.state`, encrypted by the OS: DPAPI (machine scope) on Windows, `systemd-creds` with the host key on Linux, AES-256-GCM with a key in the System keychain on macOS. A copy of an encrypted file is useless on another device. `systemd-creds` needs systemd 250 or later: on older Linux systems (Ubuntu 22.04 and 20.04, Debian 11, RHEL and Rocky 8, Amazon Linux 2) the file stays plain, readable by root only, as `config.json` was. The saved enrollment token and the upload-inspection CA's private key are sealed the same way (#636)
- `config.json` is now a one-time import: the agent merges it into its state when it changes, and deletes it once the agent has signed in and reported, so the backend key no longer stays on disk in plain text (on Linux, only with systemd 250 or later, as above). Generic installers enroll without one; to change a setting by hand, put a `config.json` holding just that setting in the data folder and restart the service (#636)

## [v5.1.2] - 2026-12-03

### Added

- Command consent: the owner is no longer asked while the screen is locked, and is asked again as soon as they unlock, sign in again or switch back to their session, instead of waiting up to 2 hours.
- Command consent: while IT requests wait for the device's owner, a badge shows how many: an icon with a red count in the Windows notification area, a shield and count in the macOS menu bar, and a tray icon on Linux desktops that support StatusNotifierItem (KDE, Xfce, Cinnamon, MATE, Budgie, Ubuntu's GNOME). Clicking it shows the request again straight away.
- notify-user: a modal mode (`"mode": "modal"`) shows the message in a native dialog in front of the user's session (Task Dialog on Windows, `display dialog` on macOS, zenity or kdialog on Linux) and waits for one of 1–2 buttons (`buttons`, default `["OK"]`) for up to `timeout_minutes` (default 30, at most 240). The task note lists each user's answer, e.g. `alice: acknowledged (OK) at 14:32`, `bob: no answer in 30 min`; the task succeeds once someone clicks a button. A payload without `mode` is shown as a notification, as before. Agents that can show the dialog advertise `desktop_modal_v1` (#600).

## [v5.1.1] - 2026-12-02

### Changed

- Windows: the command consent prompt is now the native Windows dialog for security prompts, with a security banner, Allow and Deny buttons that say what each does, and a Details section with the script name, SHA-256, variables and expiry. View the script opens a read-only viewer with PowerShell syntax highlighting, line numbers and a variables table (#595).

### Fixed

- Windows: the command consent dialog and the DLP override prompt now appear on screen. They opened hidden, so a request waiting for the device owner timed out unseen and was asked again, unseen, every 2 hours (#593).

## [v5.1.0] - 2026-12-02

### Added

- **Uninstall the agent from the console** (#578): a new native task, `agent-uninstall` (capability `agent_uninstall_v1`), on Windows (MSI or install.bat), macOS (pkg or install.sh) and Linux, in both builds. The agent gets the uninstall token at run time with `agent_get_uninstall_grant`, keeps it in memory only and checks it against the synced hash. Then it starts a detached uninstaller, reports the task as succeeded and calls `agent_report_uninstall`. The uninstaller removes the service, the files and the folders. A refused grant or a wrong token removes nothing. Contract: Compliance-OS#1247.
- Windows asks the device's owner before a command a person started runs (#581). The service checks each request's script and variables against their hashes. It then shows a dialog in the console session, only to the user the console lists as the device's owner, with **View script**, **Allow** and **Deny**. It records the click locally and reports it to the console. The task runs only with that local "allow", 30 minutes or more later. The agent advertises `command_consent_v1` on Windows (full build only), so the console routes these approvals to the device. A dismissed request is asked again after 2 hours or at the next sign-in. macOS and Linux still approve in the portal.
- Installers can pin custodian consent mode for devices without an interactive owner (#581): the MSI takes `CONSENT_MODE=custodian` (applied before the service first starts), and `install.sh` / `install.bat` take `--custodian`. Without it, a reinstall or upgrade keeps the device's mode. `sentinelgo -consent-mode` now also works as SYSTEM and creates the config folder if the agent hasn't run yet.
- macOS asks the device's owner before a command a person started runs, as Windows does (#586, #581). The owner sees an AppleScript dialog with **View script** (read-only, in Quick Look), **Deny** (the default button) and **Allow**. The agent now advertises `command_consent_v1` on macOS and enforces the owner's local consent there. Linux still approves in the portal (#587).
- Linux desktops ask the device's owner before a command a person started runs (#587, #581). This needs zenity or kdialog installed. The dialog offers **Allow**, **Deny**, **Not now** and **View script**; closing it or pressing Return never allows a command. With a dialog tool installed, the agent advertises `command_consent_v1` and enforces the owner's local consent; it checks for the tool each time, so one installed later takes effect without a restart. Without one, for example on a server with no desktop, the device stays on portal approval, or uses `--custodian`.

### Security

- `sentinelgo -stop` and `-status` no longer run or kill a program another local user started with `sentinelgo` in its name or arguments (#580, VAPT 1.1 finding #2). They now act only on processes whose executable is the installed agent binary (`/opt/sentinelgo/sentinelgo`, `Program Files\SentinelGo\sentinelgo.exe` or `C:\SentinelGo\sentinelgo.exe`) and, on Linux and macOS, that run as root. The version comes from the installed binary, never from a path in the process list. Run them as root or Administrator to see the service.
- The agent refuses any task without a valid `provenance` (`request`, `policy`, `remediation` or `housekeeping`), including tasks from a console that doesn't send it yet (#581, VAPT 1.1 finding #6). **Release order:** ship this agent only after the console release with two-party command requests (Compliance-OS#1283) is installed on the servers; against an older console every task is refused.
- Before a task's script is written to disk, the agent checks it and the payload against the task's `script_sha256` / `payload_sha256`, and writes `payload_json` as `payload.json` byte for byte (#581).
- Local consent for commands a person starts (#581): in `owner` mode the agent runs such a task only with a matching record of the owner's click on the device and after a 30-minute grace period, refusing it otherwise with `consent_missing` or `consent_mismatch`. It's enforced only on operating systems whose consent dialog is available; none are yet, so they stay on portal approval for now. The mode is reported as `consent_mode`. `sudo sentinelgo -consent-mode custodian` (or an elevated prompt on Windows) pins custodian mode for devices without an interactive owner; the server can't change it.

## [v5.0.1] - 2026-11-30

### Added

- Windows software inventory now reports each program's uninstall key name
  (`product_code`, the ProductCode GUID for MSI installs), whether Windows hides
  it from Apps & features (`system_component`), its parent key and release type
  for updates and child components, the vendor homepage (`homepage_url`,
  http(s) only), and the package family name of Microsoft Store apps. The
  console uses them to match installed software to winget and Store packages.
- Uninstall protection (Windows): with it switched on in the console, removing
  the agent needs the device's uninstall token. The agent syncs the token's
  hash from the console every 15 minutes (`agent_get_uninstall_protection`;
  it never holds the token). The MSI's uninstall runs the new
  `sentinelgo uninstall-check -token …` and fails without the right token
  (`msiexec /x … UNINSTALL_TOKEN=…`); `sentinelgo -uninstall` takes
  `-uninstall-token -` (read from stdin). Major upgrades never need it, and a
  device that hasn't synced yet lets the uninstall through. A deterrent, not
  tamper protection: an administrator can still remove the service by hand.
  This is the first release with `uninstall-check`; set the backend's
  `UNINSTALL_CHECK_MIN_VERSION` to it (#566).
- **Enroll in MDM** on a Mac now shows the enrollment profile signed by the ComplianceOS server when the server offers it (ComplianceOS with BrainStation-23/Compliance-OS#1164), so macOS shows who it is from. If the signed copy can't be fetched, the agent shows the unsigned profile as before. (#570)

### Changed

- YARA: the engine is go-yara v0.11.1 (was v0.10.0), and the status reports `engine_version` `0.11.1` (#559).

### Removed

- The inventory no longer sends `status`, the top-level `tpm_version` (still
  sent in `security_info.hardware_security`), `admin_grants` or the `yara`
  summary, and package uploads no longer send `collected_at`. The server never
  read them. The `X-Device-ID` header is no longer sent on DLP, audit-log and
  MDM calls; the server identifies the device from the agent's token.
- The agent no longer advertises the capabilities `users_inventory_v2`,
  `exposure_scope_v1`, `local_admin_v1`, `windows_mdm_state_v1`,
  `dlp_at_rest_v1` and `apple_mdm_state_v1`, which nothing on the server
  checks. The features themselves are unchanged.

### Fixed

- Windows software inventory: an uninstall key name with leading or trailing
  spaces is reported as it is, so it matches the key in the registry.
- Token enrollment: a 404 from the server (enrollment not deployed yet) is
  retried instead of marking the token as refused until a new one is staged.
- A Linux agent no longer tries first-boot token enrollment, which the server
  doesn't offer for Linux: it logs once that a per-device `config.json` is
  needed, and `sentinelgo enroll` refuses the token instead of saving it.
- A `400` answer from enrollment is now treated as a rejected token, and a
  rejected token is not sent again until it is replaced.
- File DLP on Windows: a network share or sync folder file the session helper
  couldn't hand to the service is checked when it is next reported, and a
  rewrite that keeps the size and puts the old modified time back is checked
  again.
- File DLP on Windows no longer checks a file in a network share or cloud
  sync folder twice when Windows reports it again after it was closed; a
  file is checked again only once it has been written to.
- Uninstall protection: a sync answer without `enabled`, or with only one of
  `salt` and `token_hash`, is refused and the stored protection is kept,
  instead of being saved as protection off or as no token required.
- macOS MDM enrollment: the signed profile's download doesn't follow
  redirects, so its one-time token only goes to the MDM host. When the
  download fails after the server may have used the token, the agent asks for
  a new enrollment profile instead of installing one that no longer works.

## [v5.0.0] - 2026-11-20

### Added

- NuGet packages in the package inventory (#535): project dependencies from `obj/project.assets.json`, `packages.lock.json` and `packages.config`; .NET global tools (`~/.dotnet/tools/.store`) as `global`; and the NuGet cache (`~/.nuget/packages`) as the new `cache` scope (downloaded, maybe run by a build, but not installed). The project scan skips `bin` and `packages` next to a `.csproj`/`.sln` and reads only `project.assets.json` in `obj`.
- Maven packages in the package inventory (#536), named `groupId:artifactId`: `gradle.lockfile` and `buildscript-gradle.lockfile`, the direct dependencies of `pom.xml` (literal versions or `${properties}` from the same file; parent, BOM-managed and range versions aren't resolved), and the `~/.m2/repository` (or the `localRepository` in `~/.m2/settings.xml`) and Gradle module caches as `cache`. `target` and `build` next to a `pom.xml` / `build.gradle` aren't walked.
- Go modules in the package inventory (#537): `go.mod` requirements (with `replace` applied; local replacements left out) and the other modules `go.sum` says were downloaded; the modules and Go version embedded in `go install` binaries in `~/go/bin` (read with `debug/buildinfo`, never run), with the standard library reported as `stdlib`; and the module download cache as `cache`.
- crates.io packages in the package inventory (#538): `Cargo.lock` entries from crates.io (path, git and other registries left out), `cargo install` binaries from `~/.cargo/.crates2.json` (or `.crates.toml`), and the crates.io download cache as `cache`. `target` next to a `Cargo.toml` isn't walked.
- RubyGems packages in the package inventory (#539): the `GEM` specs of `Gemfile.lock` / `gems.locked` (platform suffixes dropped), and installed gems (user, rbenv, rvm, asdf, mise, system and Homebrew Ruby, RubyInstaller), read from the gemspec file names in `specifications/` and `specifications/default/` without running any Ruby.
- Pub, Hex, SwiftURL and CRAN packages in the package inventory (#540): `pubspec.lock` (pub.dev packages), `dart pub global activate` packages and the Pub cache; `mix.lock` (public Hex packages); `Package.resolved` v1–v3 (pins with a version, named by repository URL); `renv.lock` (CRAN and Posit Package Manager packages) and installed R libraries (`DESCRIPTION` with `Repository: CRAN`). The walk skips `build` next to `pubspec.yaml`, `deps` and `_build` next to `mix.exs`, `Pods` next to a `Podfile`, and `renv/library`.
- The agent sends an ecosystem only when the server lists it in `agent_get_package_settings` (`ecosystems`). A server without the list gets npm, PyPI and Composer only, as before, so an older server never rejects a snapshot; roots of ecosystems the server doesn't accept aren't read.
- More npm sources in the package inventory (#541): `bun.lock` (Bun 1.2+; the binary `bun.lockb` can't be read without Bun and is counted in the log instead), Bun global installs, pnpm global installs (their links are followed only inside pnpm's own store) and Node versions installed with asdf or mise.
- More PyPI sources in the package inventory (#542): pipx venvs, uv tools and uv-managed Pythons, conda (Anaconda, Miniconda, Miniforge, Mambaforge: base and named envs, pip-visible packages only), Microsoft Store Python and Pythons installed with asdf or mise; and the `pdm.lock` and PEP 751 `pylock.toml` / `pylock.*.toml` lockfiles.
- Virtualenv packages for Python projects without a lockfile (#543). When a project has no Python lockfile (or only a `requirements*.txt` that isn't fully pinned), the project scan reads the `site-packages` of its `.venv`, `venv` or `env` folder, if that folder has a `pyvenv.cfg`, and reports them as `project` packages located at the virtualenv. Nothing else in the virtualenv is walked.
- A read-only build of the agent (`-tags readonly`, `make readonly`) that only reports (#547). It has no script execution (console scripts, inline bodies, artifacts) and no device actions (`device-reboot`, `firewall-enable`/`-disable`, `local-admin-add`/`-remove`, `admin-password-rotate`, `mdm-sync`, `mdm-unenroll`). DLP detects and reports every match as monitored but never blocks, warns, prompts or redirects uploads. YARA, `notify-user` and `mdm-enroll` are off in it for now. The code is left out of the binary, so no setting or server reply can turn it back on, and such tasks fail with "not available in this read-only build". The inventory carries `build_flavor` (`full` or `readonly`) and `build_features` (the features compiled in: `scripts`, `device_actions`, `dlp_enforcement`, `yara`, `notify_user`, `mdm_enroll`; `[]` in the read-only build), and the read-only build doesn't advertise the capabilities it lacks.
- Every release ships the read-only build next to the full one: `sentinelgo-readonly-<os>-<arch>` binaries, signed, in SHA256SUMS, with SBOMs and attestations (#548). `install.sh` and `install.bat` take `--readonly` to install it.
- The updater follows the build the server assigns: a `flavor` in `get_latest_agent_release` other than the running build's is installed at the same version too, watched by the update health check, so the console can move a device between the full and the read-only build in either direction. A release row whose asset isn't the build it names is refused, and a read-only agent never takes the full build from a server that doesn't send `flavor` yet.
- Read-only MSI and macOS package (#550): every release also ships `sentinelgo-readonly-windows-amd64.msi` and `sentinelgo-readonly-darwin-universal.pkg`, the generic installers built from the read-only binaries, for deploying read-only agents with a third-party tool (Intune, GPO, Jamf…). They are signed, in `SHA256SUMS` and attested like the full ones; the package is notarized when the release keys are set. Both builds' MSIs share the UpgradeCode, and both packages the identifier `com.sentinelgo.agent`, so installing one build's installer replaces the other at the same or a newer version. Enrolling with them needs a deployment token from the server (Compliance-OS#1082).
- `sentinelgo-installers.json` lists every build's installers under `flavors`, keyed by build (`full`, `readonly`); the top-level `msi` and `pkg` still describe the full build.
- The enrollment request carries `build_flavor` and `build_features`, so the server can refuse a token issued for another build. `sentinelgo -version` prints a `Build flavor:` line.

### Changed

- macOS `mdm-enroll` (profile method) guides the user through approving the enrollment profile (#545). The agent waits up to 10 minutes, within the task's deadline, for the console user to be at the Mac (recent input, screen unlocked), and fails with `user_idle_timeout` if they never are. It fetches a new profile for every presentation; the once-a-day limit is gone and `force` is no longer needed. It opens System Settings at Device Management (Profiles on macOS 12 and earlier) and shows a dialog that says what to click. Until the Mac is enrolled, its user is offered an **Enroll now** dialog every 4 hours while they're at the Mac, which presents a new profile on the spot.

### Fixed

- `install.sh` re-runs itself under sudo with the command it was given; `./install.sh uninstall` (or `update`, `fix-service`) run as a normal user used to re-run as `install` (#548).
- The Windows MSI removes the installed version inside the install transaction (#556), so an upgrade or a switch between the full and read-only MSIs that fails rolls back to the agent that was there, instead of leaving the device with none.

## [v4.0.13] - 2026-11-17

### Added

- macOS: releases include `sentinelgo-darwin-universal.pkg`, a generic installer package for MDM (#352). It holds one universal binary at `/opt/sentinelgo/sentinelgo` and no `config.json` (the agent enrolls from MDM managed preferences), and installs and starts the launchd job with `sentinelgo -install`. When the `MACOS_INSTALLER_P12` secret holds a Developer ID Installer certificate, the package is signed, notarized and stapled, and listed in `sentinelgo-installers.json` for the backend's MDM mirror. Until then it ships unsigned and isn't listed, since MDM can't install it. CI builds and test-installs the package on every pull request.
- YARA: rules can use the `pe` module (#419). Rules with `import "pe"` used to be skipped as `unsupported_module:pe`. They now compile and match Windows executables on headers, sections, imports, exports, imphash, Rich header, resources, version info and Authenticode signature metadata. An executable up to 64 MiB is read whole so fields at the end of the file (signatures, checksum) work. Larger ones stream, and those fields stay undefined. `elf`, `macho` and `dotnet` are still unsupported.
- macOS: releases notarize the agent binaries with Apple (#491). When the binaries are signed with a Developer ID certificate and the `APPLE_NOTARY_KEY_P8`, `APPLE_NOTARY_KEY_ID` and `APPLE_NOTARY_ISSUER_ID` secrets hold an App Store Connect API key, the release submits both binaries with `notarytool` after code signing. Developer ID signatures now carry Apple's secure timestamp, which notarization requires. If Apple rejects the binaries the release stops; if Apple doesn't answer within 30 minutes the release goes out signed, with a warning. Signatures from an internal CA are signed as before and not notarized.
- YARA: scan summaries say why files weren't scanned and why a scan stopped (contract v1.2, #497; capability `yara_scan_report_v1`). They now carry skips and errors by reason (too large, timed out, access denied, locked, listing failed, …), the end reason (time or file limit, cancelled, threat hunting turned off, worker failure, shutdown), the bytes read, the time paused for the CPU budget or battery, the scope (folders, exclusions, limits, ruleset revisions) and up to 200 problem files with the OS error text. In hashed path mode their paths are hashed like match paths. A stopped scheduled scan keeps the breakdown when it resumes. All fields are optional, so older servers ignore them.
- YARA: a running scan reports its progress (#498). Scheduled and on-demand scans send a `scan_progress` event with the files scanned, skipped and failed so far, the matches, which folder of how many it is in and how long it has run, at most every 2 minutes. No paths are sent. Only the latest progress waits in the queue while the device is offline. The agent sends it only when the server's bundle asks for it, so older servers never receive it.
- Updates: an upgrade rolls back on its own when the new version doesn't work (#503). The agent keeps `<exe>.backup` and writes `update_marker.json` next to the config. Before replacing the binary, it starts a watchdog: a copy of the old binary running `sentinelgo update-watchdog`, as a transient systemd unit on Linux, in its own session on macOS, or as a detached process on Windows. If the watchdog can't start, the update doesn't go ahead. The new version starts its own watchdog if none is running, for example after a reboot. It is healthy once it has signed in and the server accepted its agent info, and then it deletes the marker and the backup. Confirming and rolling back share a lock, so only one of them happens. Otherwise, 10 minutes after its latest start or after more than 3 starts, the watchdog restores the backup and restarts the service. A new version that is running but offline, while the watchdog can't reach the server either, gets more time, for up to 24 hours. Every version rolled back on the device is skipped until the server offers another one. That holds even if the rollback record can't be written, and after 24 hours for an update that never stayed installed. The restored agent logs the rollback, so it shows up in the uploaded agent log, and the watchdog logs to `update_watchdog.log`. While an upgrade waits for its health check, the agent doesn't start another one. Server-approved downgrades (#505) aren't watched.
- Updates: agents roll back to an older release when the console marks it as latest for an emergency rollback (#505). The server sets `allow_downgrade` on the `get_latest_agent_release` row only during an admin-initiated rollback. Without it an older release is still ignored, and equal versions never reinstall. The SHA-256 and signature checks still apply. Scheduled checks, the startup check and the `agent-update` task (push now) all follow this rule. The agent logs `Rolling back: vA -> vB (server-approved downgrade)`.
- Self-update: while an update waits for its health check, a boot job starts the update watchdog after a reboot (#516): a systemd unit on Linux, a LaunchDaemon on macOS, a scheduled task on Windows. Before, the watchdog didn't survive a reboot, so an update that crashed before its health check started after a reboot was never rolled back. The boot job runs the watchdog copy of the previous release, never the new binary, and is removed once the update is confirmed healthy or rolled back. After a reboot the new binary gets a full 10 minutes to start; if it hasn't by then, the update is rolled back.
- File DLP: the upload inspection status reports uploads to listed sites that the proxy couldn't inspect (#527). `files.deep_inspection.uninspectable_counts` counts them by reason (`tls_untrusted`: an app refused the inspection certificate, so it pins certificates or doesn't trust the device CA; `websocket`: a WebSocket connection, relayed but not read; `too_large`: over `max_file_bytes`). `uninspectable_hosts` lists up to 20 hosts with reason, count and first/last time, the host only. Admins can now tell "inspected and clean" from "never inspected". They aren't sent as DLP events yet, because the server doesn't accept them.

### Changed

- YARA: the engine is go-yara v0.10.0 (was v0.9.0), and the status reports `engine_version` `0.10.0` (#419). The current YARA Forge core set (20261115) failed to compile as a whole on v0.9.0, because v0.9.0 rejects rules that use both `base64` and `base64wide`. On v0.10.0, 5,051 of its 5,089 rules compile (99.3%).
- Build: Go 1.27 or newer is required (go-yara v0.10.0 needs it), and CI lints with golangci-lint v2.15.0.
- YARA: the scan skip cache and checkpoints are keyed by engine version too (#419). After this update, the first scheduled scan rescans files already found clean, so the newly enabled `pe` rules see them. It takes as long as a first scan.
- macOS: code-signed agent binaries now use the identifier `com.brainstation-23.sentinelgo`, the App ID registered with Apple, instead of `com.sentinelgo.agent` (#491). No release has been signed yet, so nothing on devices changes. The launchd label and the managed-preferences domain stay `com.sentinelgo.agent`.

### Fixed

- YARA: a Windows executable whose first bytes look like UTF-16 text is still typed `executable.pe` (#419), so `pe` rules see the whole file (signatures, checksum, resources) and the `filetype` external is right. This includes executables whose PE header starts past the first 8 KiB: the engine confirms those from the whole file (up to 64 MiB), whatever the ruleset imports. DLP evidence reports these files as `executable.pe` too, not `text.utf16le`.
- YARA: an on-write report window belongs to the bundle that opened it (#497). After an evidence-mode change (full to hashed paths), a scan that started under the old bundle no longer reopens an old window, and new files never land in a window with the old mode, so a hashed-mode summary never carries a plain path. The dropped result isn't stored in the skip cache either, so a match it found is reported by the next scan instead of being skipped.
- YARA: `scan_progress` is sent at most every 2 minutes whatever the bundle asks (#498); a shorter `interval_seconds` was honoured down to 1 minute. Re-queuing a progress event that is still queued no longer moves it behind newer events, so the queue cap keeps dropping the oldest first.

## [v4.0.12] - 2026-11-15

### Fixed

- File DLP (uploads): only files are checked now. Chat messages, form posts and
  other web API calls to an inspected site are no longer treated as files, so a
  policy no longer blocks typing "Hi" into ChatGPT. Files sent as multipart,
  to object storage (Azure Blob, S3, Google resumable uploads, tus) or with a
  file name are still checked, and the event shows the file name (#494).
- DLP phone number detector: a bare 10-digit number starting with 1 (a Unix
  timestamp) is no longer reported as a phone number (#494).
- Threat hunting (YARA): a scheduled scan now scans a file that matched last time again, even when it hasn't changed, and every scan summary lists each rule it found and in how many files, including matches it doesn't send again. The console uses this list to close a match alert only after a full scan shows the rule is gone, instead of closing alerts for files that are still on the device (#496).

## [v4.0.11] - 2026-11-14

### Added

- Windows: DLP at-rest classification (#331 part 2). With the bundle's new `modules.files.at_rest` on, and process taint or taint blocks on (they are what use it), the agent scans the files in each user's Documents, Desktop and Downloads and their OneDrive, Dropbox, Box, Google Drive and iCloud Drive folders (or the folders `at_rest.folders.windows` lists; `~` is every profile, `%VAR%` and `*` are expanded, `at_rest.exclude` leaves folders out) ahead of time and keeps each verdict. When a program then opens or copies such a file, process taint and taint blocks take the stored verdict instead of scanning first, so a taint block starts as soon as the open is seen; those events carry `scan.verdict_source: "at_rest"`. Classification runs in its own sandboxed scan worker at background CPU and IO priority, within `max_cpu_percent` of one core (default 10), and pauses on battery (`skip_on_battery`, default on). After the first pass only new and changed files are read: the NTFS/ReFS change journal (USN) is read every 2 minutes, and the folders are walked again every `rescan_hours` (default 24), skipping unchanged files without reading them. A new policy version classifies everything again. Removable drives and network shares are never walked. The store (`dlp-at-rest.db` in the config folder, SYSTEM and Administrators only) keeps a hash of each path, the file's identity and, for files with findings, detector ids, counts, match hashes and the file's SHA-256: never content, masked matches or paths. Turning `at_rest` off deletes it. The DLP status reports `files.at_rest` (state, folders, files and sensitive files, last full pass, files read, errors, the journal per volume), `files.stats.at_rest` (verdicts taken from the store) and the capability `at_rest` (`unsupported:not_on_windows` on Linux and macOS, `unsupported:no_taint` without process taint or taint blocks). The agent now advertises `dlp_at_rest_v1` on Windows. Nothing changes until the backend sends the block.
- macOS: the inventory's `mdm` block now carries the agent's own code signature and Full Disk Access state, `mdm.agent` (#339), so the server can build the Full Disk Access grant (a PPPC profile) for each Mac from what that Mac reports, without anyone typing in a bundle ID or team ID (Compliance-OS#530). `code_signature` has `path` (the app bundle when the agent runs from one, else the executable), `identifier`, `team_id` (only for a Developer ID signature, else null), `signature` (`developer_id`, `adhoc`, `unsigned`, or `other` for an Apple-issued certificate that isn't Developer ID) and `designated_requirement` (the same text as `codesign -d -r-`). They're read from the running process through Security.framework (`SecCodeCopySelf`, through purego); a Developer ID signature is recognised by checking the code against Apple's Developer ID requirement. `full_disk_access` is `granted`, `denied` or `unknown`, checked on every inventory, so a grant or revocation shows up without a restart. The block is left out on Windows and Linux. `sentinelgo mdm status` shows the signature and path.
- macOS: releases can ship code-signed agent binaries (#352). When the `MACOS_CODESIGN_P12` and `MACOS_CODESIGN_P12_PASSWORD` secrets hold a code-signing certificate (an internal CA's for now, later Developer ID), the release workflow signs `sentinelgo-darwin-amd64` and `sentinelgo-darwin-arm64` on a macOS runner with the identifier `com.sentinelgo.agent` and the hardened runtime, before the Ed25519 signatures, `SHA256SUMS` and SBOMs are made. Without the secret the binaries ship unsigned, as before. MDM profiles (Full Disk Access, notifications) can then pin the agent by a signature that stays the same across releases. `install.sh`, `sentinelgo -install` and the updater now keep a certificate signature that verifies, and sign ad-hoc only binaries that have none. Before this change they always re-signed ad-hoc, which replaced any certificate signature. See RELEASE.md, "macOS code signing".
- File DLP pilot summary (#430). The DLP status's `files` block gains `summary`: for each file channel, the files recorded since the agent started (`events`), counted by `actions` (monitored, warned, blocked, overridden, quarantined, deleted) and by `would_have` (what audit-only stopped the agent doing: blocked, quarantined, deleted, network_blocked), the files quarantined or deleted (`remediated`), and the `detectors` that matched (at most 50 ids per channel, the rest in `detectors_other`). An event aggregated over several files counts as its `repeat_count`. Counters are totals since `since` (the agent's start), like `files.stats`, so the backend can chart a pilot ring's would-have-blocked numbers per channel and detector without reading the raw events; a newer `since` means the agent restarted. Nothing is sent that the events don't already carry: no file names or paths.
- `sentinelgo dlp status` shows file DLP's local state: the cached bundle's files module (enabled, audit-only, `on_close_violation`, `untrusted_devices`), whether the emergency switch `dlp-files-off` is on, and how many files the quarantine folder holds and their size (never their names). New support runbook `docs/dlp-file-runbook.md`: the switches and their reach, the emergency switch per OS and what it doesn't stop (Windows blocked apps), the quarantine folder, and how to give a quarantined file back.

### Changed

- Audit logs: only `high` and `critical` events are sent (#484). The agent used to send nearly everything it collected (Windows System events down to Information, every Defender event, each process start and firewall connection, every journal entry, the macOS unified log with `--info`), which cost bandwidth, CPU, the local queue and server storage while burying what matters. Severity is the OS level, raised for security events the OS logs too low, then everything below `high` is dropped on the device and counted (`DroppedLowSeverity`, shown by `sentinelgo -logging-stats`); the checkpoint still moves past dropped rows. Re-graded: on Windows, Security 1102 (log cleared) and 4719 (audit policy changed) are critical, and 4625 (failed logon), account and local group changes (4720–4726, 4731–4734, 4738) and 4739 are high; System 104 (log cleared) is critical and 7045 (service installed) high; Defender detections, failed actions and protection turned off (1006, 1008, 1015, 1116, 1118, 1119, 5001, 5010, 5012) are critical, and actions taken and configuration changes (1007, 1117, 5004, 5007, 5013) high; PowerShell 4104 at Warning (suspicious script block), Task Scheduler 106 (task registered), Firewall 2003 (profile setting changed) and Remote Desktop 1149 (sign-in) are high. On Linux and macOS, sshd sign-ins and failed sign-ins (including `sshd-session`), sudo and su failures, and account and group changes (useradd, userdel, usermod, groupadd, groupdel, gpasswd, chpasswd, `passwd`) are high. The sources are queried for less: Windows channels ask for Level 1–2 plus those IDs (4624, 4634, 4648, 4672, 4656, 4663, 4670, 4688, 5156, 5157 and the time-service events are no longer collected); `journalctl` asks for priority err and above or the auth facilities; `log show` asks for errors, faults and the sudo, sshd and su processes, and reads the process from `processImagePath`, which `log show` actually emits. See `docs/WINDOWS_EVENT_LOG_CHANNELS.md`.

## [v4.0.10] - 2026-11-13

### Fixed

- Upload inspection: when something removed the system proxy setting that sends uploads through the inspection proxy, the agent didn't put it back and still reported it as in place, so uploads went past inspection unnoticed (#477). The agent now checks the setting itself every 10 seconds and applies it again: on Windows the machine's `AutoConfigURL` and the per-machine proxy policy, on macOS each network service's automatic proxy, including services added since. Running browsers pick up the change without a restart on Windows. When another product has set its own proxy there, the agent leaves it alone and reports `unsupported:existing_proxy` instead of `active`. The upload inspection stats gain `redirect_repairs`, the number of times the setting was put back, so a console can show that something keeps removing it.

## [v4.0.9] - 2026-11-12

### Added

- Windows: DLP network controls, part 2: taint blocks (#427, Compliance-OS#910). With `network_control.taint_block` on, when an app in `egress_apps.windows` (matched by name, or by path with `%VAR%` and `*`) opens a file under the user profiles (AppData excluded, where browsers and chat clients open their own files) that a `file.upload` policy with action `block` or `block_override` matches, the app's new connections are refused for `minutes` (1–60, default 10), except to loopback and `allow_destinations`, and the user is told why. The file is scanned in the sandboxed workers through the verdict cache, and an app is judged again for the same file only after 10 minutes. One event per block: channel `file.upload`, `destination.type: "network"`, `correlation.method: "taint"` with the file's hash and name, and `network_block: {until, minutes}`; in audit-only the event is `monitored` with `would_have: "network_blocked"` and nothing is blocked. It uses the ETW trace process taint already runs (started for taint blocks alone too); when the trace can't start, `network_control.taint_block` says why. WFP matches an app and not a process, so a block covers every window of that app, and connections it already has stay open. A scan takes a moment, so a very fast upload can finish first. The status counts the active blocks and the last one (`files.network_control.taint_blocks`), and `files.taint_block_dropped` the opens dropped when the queue was full. The agent now advertises `dlp_network_control_v1` on Windows.
- Windows: DLP network controls, part 1: blocked apps (#427, contract proposed on Compliance-OS#910). When the bundle's new `modules.files.network_control` is on and the files module isn't audit-only, apps listed in `blocked_apps.windows` lose all outbound network access except to loopback and the `allow_destinations` (host names, `*.` patterns, IP addresses or CIDR ranges; host names are resolved and kept current on their DNS TTL). Paths can use `%ProgramFiles%`-style variables; `%LOCALAPPDATA%`, `%APPDATA%` and `%USERPROFILE%` are expanded for every local profile, and apps not installed yet are picked up within 30 seconds of appearing. The block is a set of WFP filters in a dynamic session of their own, so they disappear if the agent dies; connections an app already had stay open. Entries with only a signer are reported as not applied (`signer_only`), as are relative paths or unknown variables (`not_absolute`) and missing executables (`path_not_found`). In audit-only nothing is blocked and the status says what would be. The DLP status reports `files.network_control` (state, applied apps, the ones not applied and why, allowed addresses) and the capabilities `network_control.blocked_apps` and `network_control.taint_block` (`unsupported:not_on_windows` on Linux and macOS).

- Linux: upload inspection backstop for apps that ignore the desktop proxy (#426 step 2). While inspection is on, the redirect is active and the files module isn't audit-only, the agent keeps an nftables table of its own (`inet sentinelgo_upload`, applied with the `nft` command) for the addresses the intercept hosts resolve to. With `direct_block: quic` (the default) it refuses UDP 443 to them, so QUIC falls back to TCP. With `strict` it also redirects TCP 443 to them into the proxy's new transparent mode, which reads the original destination from conntrack and the host from the TLS SNI: an intercepted host is decrypted and inspected, and any other site on the same addresses (or a connection without SNI, or not TLS) is passed through untouched, so a shared CDN address doesn't break other sites as a block would. The proxy's own connections carry a socket mark the rules let through, so they never loop. The table is removed when the block stops, on the next start after a crash and on uninstall. `files.deep_inspection.direct_block` is now reported on Linux too (`unsupported:no_nft` without the `nft` command), with a new `tcp` field: `refuse` (Windows, or Linux without a loopback listener for that address family) or `redirect` (Linux).

- Server-side agent settings (#466). The console can now turn audit-log shipping off and on and set the task polling, log flush, software sync and services sync intervals on already-enrolled devices, without reinstalling. The agent reads the `config` block that `agent_get_tasks` and the `agent_enqueue*` replies carry (sentinel-ops#902) and applies it within one task poll: audit logs off stops collection, drops the upload queue and keeps the checkpoints ("Audit logs disabled by server"); on again resumes from the checkpoints; changed intervals retime the running loops. Blocks are applied only when their `version` is newer, intervals are clamped (polling ≥ 10s, flush ≥ 30s, syncs ≥ 5m, all ≤ 24h), and the applied block is saved in `config.json` as `server_config`, so it survives a restart. A local `audit_logs_enabled: false` stays off whatever the server says. Nothing changes until the server sends the block.

- YARA on-write scanning (#418, contract v1.1). When the bundle's new `on_write` block is enabled, files written or renamed into watched folders are scanned as soon as they have been quiet for 2 seconds, so a dropped tool is found in seconds instead of at the next scheduled scan. By default the agent watches each user's Downloads, Desktop, temp and startup folders and the system's temp and autostart locations. The bundle can list other folders and exclusions per OS. The agent uses the notifications file DLP already relies on: fanotify `FAN_CLOSE_WRITE` (plus `FAN_MOVED_TO` on Linux 5.9+), `ReadDirectoryChangesW` and FSEvents. There is no driver, and nothing is blocked or waits on a scan. Bursts are bounded: at most 16,384 files wait at once and the rest are counted as dropped (the next scheduled scan covers them). On-write scans share the YARA worker below on-demand scans and above scheduled ones, within the bundle's CPU budget, and use the skip cache. Matches are reported with `trigger: on_write` and de-duplicated like scheduled ones, and each window of up to 24 hours ends with one `scan_summary`. `sentinelgo yara status` shows the folders watched, waiting and dropped files and the current window. New capability `yara_on_write_v1`; the backend sends `on_write` only to agents that report it.
- Windows: local admin password rotation with escrow (#361). The agent rotates the built-in Administrator's password (found by SID, so a renamed one is found too), or a named local account's, on a schedule (every 30 days by default), after the account is used (8 hours after its last logon by default) and when the console asks (after a reveal, or Rotate now through the new `admin-password-rotate` task). Each password is generated on the device with `crypto/rand` (14–64 characters, Windows LAPS' complexity levels) and **escrowed to the backend's vault before it is set**, then confirmed. If the device is offline or the escrow fails, the password isn't changed, so the vault always has the one that works. A rotation interrupted by a crash is settled after the restart from the account's password-last-set time. The password is never logged, never written to disk and never sent anywhere but the escrow call. The password is set through `NetUserSetInfo`, never on a command line. The agent stands down and reports `managed_by` when Windows LAPS (CSP, Group Policy or local config) or legacy LAPS manages the device, and does nothing on domain controllers. It stays off until the console turns it on, and stays idle while the backend lacks the RPCs (`agent_get_admin_password_policy`, `agent_escrow_admin_password`, `agent_confirm_admin_password`, Compliance-OS#892). New `admin_password_rotation_enabled` setting in `config.json` (default `true`) turns it off on one device. New capability `admin_password_rotation_v1` (Windows). See `docs/admin-password-rotation.md`.
- Threat hunting with YARA rules (#404, #414, #416, #417). Admins publish YARA rules in the SentinelOps console and the agent scans files with them on a schedule or on demand, then reports which files matched: rule and ruleset, string identifiers (`$s1`), SHA-256, size, owner and path (or only a hash of the path, in hashed path mode). Never file content or matched bytes. It is threat hunting, not an antivirus: nothing is blocked or deleted. The agent now advertises `yara_scan_v1`, so the backend starts sending it rules once the organization turns threat hunting on (off by default).
  - Scans: each schedule runs every `every_hours`, at a per-device offset within `jitter_minutes` derived from the agent id (stable across restarts), so a fleet doesn't start at once. `quick` scans the folders malware usually lands in, `full` every local drive, `custom` the listed folders. The new `yara-scan` native task starts a scan from the console and answers at once with `{scan_id, state: started}`; the outcome arrives as a `scan_summary` event. `yara-scan-cancel` stops the running scan. One scan runs at a time: an on-demand scan pauses a scheduled one, which continues afterwards; a second on-demand scan answers `busy`. When the service stops, a scheduled scan is checkpointed and continues after the restart.
  - Guardrails: the scan pauses on battery and above the bundle's CPU budget (25% of one core by default), skips network and removable drives, cloud files that aren't on the device, files over 100 MB and unchanged files since the last scan, and stops after 240 minutes or 500,000 files (`partial`, continued next time). Files are read only by one sandboxed worker at background CPU and IO priority, separate from file DLP's.
  - Events wait in an on-disk queue and are uploaded every minute (`agent_enqueue_yara_events`), so an offline device sends them when it's back. The inventory carries a `yara` summary (state, rules applied, worker health, last scan, queued events).
  - New `yara_enabled` setting in `config.json` (default `true`): `false` keeps scans and workers off on that device whatever the console says, and the console shows it as disabled locally. New `sentinelgo yara status [-json]` shows the applied rules (names and skipped rules, never rule text), worker health, the running and last scan, the schedules' next runs and the event queue. `sentinelgo -uninstall` removes the YARA cache, state and queue. See `docs/yara.md`.
- YARA ruleset sync (#411, #412). The agent polls the new `agent_get_yara_ruleset` RPC every 15 minutes (the new `yara-ruleset-sync` task) and reports what it applied. Rule sources are downloaded from Storage and rejected unless their size and SHA-256 match the bundle, then compiled in a sandboxed scan worker (never in the service) before they replace the previous rules; if anything fails, the last good rules stay and the status says why (`download_failed`, `compile_failed`, `worker_unavailable`, ...). The rules are cached in `yara/` next to `config.json`, readable by root/SYSTEM and Administrators only, so they survive an offline reboot; a disabled ruleset deletes the cache. YARA scans run in their own pool of one sandboxed worker, separate from file DLP's, with a per-file timeout.
- Windows MSI for MDM and silent installs (#358). Each release now includes `sentinelgo-windows-amd64.msi`, one package for every device: `msiexec /i sentinelgo-windows-amd64.msi /qn SERVER_URL=… ANON_KEY=… ENROLLMENT_TOKEN=…` installs the agent in `C:\Program Files\SentinelGo` as the `SentinelGo` service and saves the single-use token, so the agent enrolls itself when the service first starts. The three properties are hidden from the installer log. Upgrades keep the agent's identity. Installed apps shows no Uninstall button for it; the MDM or an administrator removes it with `msiexec /x`, which leaves `C:\SentinelGo\.sentinelgo`. The release also includes `sentinelgo-installers.json`, with the MSI's ProductCode and SHA-256 for deployment tools. The MSI isn't Authenticode-signed yet.
- npm, PyPI and Composer package inventory (#421, global installs). The agent reports the packages installed globally for the machine and for each user: global `node_modules` (npm's default prefix, Homebrew, nvm, nvm-windows, fnm, Volta), Python `site-packages` (system, Homebrew, python.org, `pip install --user`, pyenv) and `composer global` installs. It only reads `package.json`, `METADATA`/`PKG-INFO` and `installed.json` files; it never runs npm, pip or composer, follows no symlinks and makes no network call while collecting. Packages go to the new `agent_enqueue_packages` RPC as full snapshots in parts of at most 5,000 packages, so the backend can match them against malicious-package advisories; when a location couldn't be read, the upload is a delta, so nothing the agent couldn't see is retired. It is off until the console turns it on: the agent polls `agent_get_package_settings` every 15 minutes and collects every 6 hours or when the settings change, and uploads an unchanged inventory only once a day. The new `sync-packages` task collects and uploads now. New capability `packages_v1`.
- Project lockfiles in the package inventory (#421), when the console turns on `project_scan`. The agent walks each user's home (or the configured `roots`) down to `max_depth` folders and reports the packages pinned by `package-lock.json` (v1–v3), `npm-shrinkwrap.json`, `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v5–v9), `poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt` and `composer.lock`, with the lockfile as the location. It never enters `node_modules`, `vendor`, virtual environments, hidden folders, `AppData` (Windows) or `~/Library` (macOS), follows no links, stays on the root's file system, skips network drives and never opens cloud files that aren't on the device (OneDrive/Dropbox placeholders, iCloud dataless files), so scanning triggers no download. Local, git and workspace dependencies are left out. A pass is limited to 3 minutes and 250,000 folder entries per run and continues where it stopped 15 minutes later; until the first pass finishes, uploads don't retire anything. The lockfile readers are small parsers of their own, with no YAML or TOML dependency.

### Fixed

- Windows: upload inspection no longer breaks whole websites (#451). Blocking direct connections to the inspected sites also blocked every other site on the same shared CDN addresses (github.com, Chrome updates), browsers before they picked up the proxy settings, and tools that ignore the system proxy (git, curl). A new policy setting, `modules.files.uploads.inspection.direct_block`, chooses how much is blocked: `quic` (the default, also for a missing or unknown value) blocks only UDP 443, so apps fall back to TCP and browsers take it through the proxy; `strict` keeps the old TCP and UDP block; `off` blocks nothing. `files.deep_inspection.direct_block` now also reports `mode` and the blocked `protocols`.
- Upload inspection: clients that require a certificate revocation check (curl and other Windows schannel/WinHTTP clients) no longer fail through the proxy with `CRYPT_E_NO_REVOCATION_CHECK` (#452). The certificates the proxy issues now name a revocation list the proxy serves itself at `http://127.0.0.1:<port>/ca.crl`: empty, signed by the device's inspection CA and renewed every few days.

### Security

- Built with Go 1.26.11, which fixes an HTTP/1 server crash in `net/http` (GO-2026-6859). The agent's local upload inspection proxy serves HTTP/1.
- First-boot enrollment errors are written to the service log with line breaks removed, so text in an enrollment server's error response can no longer add forged lines to the log (CodeQL alerts 224 and 225).

## [v4.0.8] - 2026-11-10

### Added

- Windows: file DLP on network shares opened by path, and the writing program for shares and sync folders (#428). Besides mapped drives, the session helper now watches the user's shares without a drive letter: live connections (`WNetOpenEnum`), remembered mappings (`HKCU\Network`) and shares Explorer has opened (`MountPoints2`), live ones first, at most 16, trusted shares skipped. A share is opened off the helper's loop, so a server that is gone can't stall it, and a share that can't be watched or goes away is tried again after a minute. With `process_taint` on, the ETW trace now also runs when only `file.network_share` or `file.cloud_sync` is on: opens on `\Device\Mup` paths are mapped to `\\server\share`, and sync folders are learned from the files the helpers hand over (never a whole profile). A handed-over file's event names the program that wrote it and uses its taint sources. The first file in a sync folder the service hasn't seen yet isn't attributed.
- Windows: upload inspection blocks direct connections to the inspected sites (#427). Apps that ignore the system proxy could upload to an intercepted site around the inspection; while the redirect is active and the files module isn't `audit_only`, the agent blocks direct TCP and UDP 443 to the addresses the exact `intercept` hosts resolve to, except from its own process (the proxy). Addresses follow the DNS TTL and stay blocked for 30 minutes after they were last seen; an address a `bypass` host shares is never blocked, and `*.` patterns can't be blocked by address. The rules are Windows Filtering Platform filters in a dynamic session, so they go with the redirect (proxy down, emergency switch, stop) and when the agent dies. `files.deep_inspection.direct_block` reports the state, the blocked address count and the hosts and patterns it couldn't cover. A site on a shared CDN address is blocked for direct connections too. New `internal/wfp`: the agent's own small WFP bindings (no driver, no new dependency).
- Linux: upload inspection redirect (#426). The proxy setting is per user on Linux, so each user's session helper points their desktop proxy at the inspection PAC script when the service asks: GNOME through `gsettings` (`org.gnome.system.proxy`), KDE Plasma 5 and 6 through `kwriteconfig` (`kioslaverc`, plus GSettings for GTK apps). It saves the user's previous values first and puts them back exactly when inspection stops, when the helper loses the service or exits, and after a crash (from a note in `~/.local/state`); values the user changed since are left alone. A user who already has a proxy keeps it (`unsupported:existing_proxy`). Each session's outcome is reported as its `upload_redirect` capability, and the device's redirect is `active` when at least one session applied it. Apps that ignore the desktop proxy aren't covered yet.
- Windows: file DLP on network shares and cloud sync folders (#330). They belong to the user's logon session, so the session helper watches the user's mapped network drives (`file.network_share`) and OneDrive, Dropbox, Box and iCloud Drive folders and a Google Drive volume (`file.cloud_sync`). It opens each written file as the user once the writer is done and hands the open handle to the service, which duplicates it out of the helper's process. The service decides from its own handle, not from anything the helper says: the share's server comes from the file's real path, a local file claimed to be on a share is refused, and the duplicate has no more access than the user's own, so remediation can only remove what the user could. Trusted shares are skipped. Deleting or quarantining a file in a sync folder also stops the sync client from uploading it, or removes the copy it already uploaded. Shares opened by their `\\server\share` path, without a mapped drive letter, are watched too (#428).
- Upload inspection in the service (#344 phase 2). When the policy turns on `modules.files.uploads.inspection` (proposed contract on Compliance-OS#532: `enabled`, `intercept` and `bypass` host lists; `audit_only` decides whether a violating upload is refused or only recorded), the agent runs the HTTPS inspection proxy on loopback, scans uploads in the sandboxed workers and serves a PAC script that sends only the listed destinations to it (bypass hosts never). On Windows it sets that script as the machine-wide proxy auto-config and adds the inspection CA to the local machine Root store; on macOS it sets each network service's automatic proxy, and the CA has to come from an MDM certificate payload (a service can't trust a root without one); on Linux the CA goes into the system bundle, and redirecting comes later. It fails open: the PAC script falls back to direct connections, a watchdog removes the redirect when the proxy stops answering or the emergency switch is on, the redirect is removed on stop, uninstall and after a crash, and it stands down (`unsupported:existing_proxy`) when the device already has a proxy configured. Turning inspection off removes the CA. `capabilities.file.upload` says whether uploads are really inspected, and `files.deep_inspection` reports the CA (fingerprint, dates, whether the system trusts it), the redirect and proxy state, and the counters.
- Windows: file DLP without a driver (#330). Removable drives (classified by the bus their disk is on, so USB hard disks count) are watched, and each file written there is scanned in the sandboxed workers once its writer has closed it. Windows has no way to hold a copy while the agent decides, so a `block` policy acts after the write: `on_close_violation` records, quarantines or deletes the file, deleting through the handle that was scanned so only that file can be removed. `untrusted_devices` makes drives no policy trusts read-only (a disk attribute that isn't kept across a re-plug, applied only when the volume can be locked, so a copy in progress is never cut off) and writable again when the setting changes, the device becomes trusted, the emergency switch is on or monitoring stops. Ejecting a watched drive isn't blocked: its watch closes when the user asks to remove it. `trusted_devices` matches the USB vendor, product and serial.
- Windows: with `process_taint` on, an ETW trace of file opens (it needs the service's admin rights) names the program that wrote a file to a drive, and a file that can't be judged on its own (unreadable, an archive) is judged by what that program opened in the user profiles before (#331). When the trace can't start, `capabilities.copy_correlation.process_taint` says why and scanning after the write keeps working.
- macOS: file DLP in the agent's daemon, without a system extension (#332). Removable drives and SMB, NFS, AFP and WebDAV shares are watched with FSEvents and files are scanned after the write, with the same `on_close_violation` and `untrusted_devices` (remounted read-only with diskutil) as Windows. `process_taint` and `os_copy_events` report `unsupported:needs_endpoint_security` until Endpoint Security, which needs Apple's entitlement.
- macOS: sandboxed scan workers (#332). As root each `sentinelgo dlp-scan` worker runs as a hidden `_sentinelgo-scan` account (or nobody), under the `pure-computation` sandbox profile where it works (no files by path, no network), else `no-network`, else resource limits only; `files.workers.sandbox` says which. The file reaches the worker as a descriptor; the worker never opens a path.

### Fixed

- File DLP: on a `block_override` block, the user's override or exception request is recorded after the block event it refers to, never before it.
- macOS file DLP: an integer beyond the 64-bit signed range in `diskutil`/`ioreg` output is no longer converted into a wrapped USB vendor or product id.
- Audit logs: the agent no longer resends batches the server already accepted (#436). Each upload chunk gets a `batch_id` when it is first formed and keeps it until the server confirms it, across retries and restarts, and each row carries its hash as `uid`; a server that recognises the batch (`duplicate: true`, BrainStation-23/Compliance-OS#828) counts as success. A chunk that fails is sent again on its own, never together with rows already confirmed. Rows uploaded in the last day aren't queued again, so an event the real-time subscription delivered and the next poll returned again goes once. Windows System events 35 and 24 were collected by two queries and are now collected once. `-collect-logs`, `-upload-logs`, `-logging-stats` and `-audit-logs` refuse to run while the agent is running, instead of starting a second pipeline on the same queue.
- Audit logs: a fresh install, or a missing or corrupt `checkpoints.json`, no longer ships years of history (#437). Windows channels and the Linux and macOS log files start at the server's retention window (3 days until the server sends one in the enqueue response, BrainStation-23/Compliance-OS#828), and rows dated outside it, or more than a day in the future, are dropped before they're queued and counted (`DroppedOutOfWindow`). A row whose timestamp can't be parsed keeps the collection time and is marked `event_data.timestamp_source: "collected"`.
- Audit logs: rows no longer exceed the server's 10 KB `event_data` limit and get rejected (#438). On Windows, `message` no longer repeats the event's named fields, which travel as their own keys. `event_data` is trimmed to 95% of the server's `max_event_data_bytes` (10,000 by default) by shortening the longest values, marked `truncated: true` with `original_bytes`; the row is never dropped. An upload body is now at most 256 KB instead of 900 KB.

## [v4.0.7] - 2026-11-06

### Added

- First-boot enrollment: on Windows the agent sends the PC's OMA-DM DeviceID and SMBIOS UUID with its enrollment token, so the backend can check a token issued to a Windows MDM enrollment against the PC that redeems it. When the backend's answer includes `mdm_host`, it is saved to `config.json` unless one is already set, so an agent installed by MDM can run `mdm-enroll`, `mdm-sync` and `mdm-unenroll` and reports `is_our_server` correctly (#398).

### Fixed

- macOS: an agent installed from a generic package now enrolls with the token from MDM managed preferences, including a profile delivered after the install. The LaunchDaemon starts the agent in service mode instead of `-run`, and `-run` itself now runs first-boot enrollment, so LaunchDaemons from older installs enroll too. A daemon that fails to start exits with its startup exit code, so launchd restarts it, instead of staying up with nothing running (#399).

## [v4.0.6] - 2026-11-05

### Added

- Windows: file DLP parses files in sandboxed worker processes, as on Linux (#328). Each `sentinelgo dlp-scan` worker starts in an AppContainer with no capabilities, so it has no network access (loopback included) and can open only what app packages may (system files) and its own executable; with a restricted copy of the agent's token: every privilege removed, Administrators deny-only, and only what Everyone, Users and Authenticated Users may open (system files, not users' profiles); at low integrity, so it can't write to normal locations; in a Job object that allows one process, caps memory at 1 GB, has no UI, and dies when the agent does. The file reaches the worker as a read-only handle the agent duplicates into it, so the worker never opens a path. Where a worker can't start in the AppContainer (it needs Windows 8 or later, and the agent adds an entry for the container to its executable's permissions), it starts without it, and where it can't start with the restricted token, at low integrity in its job; the status's `files.workers.sandbox` says which (`appcontainer,low_integrity,restricted_token,job`, `low_integrity,restricted_token,job` or `low_integrity,job`). A worker that hangs is killed at the scan deadline. The upload proxy (`sentinelgo dlp proxy`) on Windows now scans uploads in these workers instead of in its own process.
- File DLP reads two more formats (#327): Outlook messages (`.msg`), with the subject, sender, recipients and body (plain text, else the HTML body without its markup) and each attachment scanned as an entry, an attached message as a message; and Excel 5/95 workbooks. An S/MIME-encrypted message is `unscannable:encrypted`. A body kept only as compressed RTF (LZFu) is decompressed and read as RTF; a corrupt one is `truncated`.
- File DLP overrides and exception requests (#336 part 2; backend Compliance-OS#581). A policy whose action is `block_override` blocks like `block`, then asks the user, in a dialog in their own session, what to do: **Continue with a reason**, **Request an exception**, or **Cancel**. The dialog uses the desktop's own tool (a WinForms dialog through PowerShell on Windows, `osascript` on macOS, `zenity` or `kdialog` on Linux) and opens after the block, never while the file operation is held.
  - **Continue:** the file is allowed for that user and channel for 10 minutes, so copying it again works, and an `overridden` event records the reason (`override.justification`). A user may override at most `override_daily_limit` times a day (default 10; 0 turns overrides off).
  - **Request an exception:** the agent sends the policy, the blocked event, the file's hash and its name (by evidence mode) and the reason to `agent_request_dlp_exception`, for an admin to approve.
  - **Approved exceptions** in `modules.files.exceptions` let the matching file (or any file of the policy), for the matching user (or anyone), through until they expire.
  - The reason is free text and personal data: it is sent with the event or the request and never logged.
  - The Linux file hook reports capability `dlp_block_override_v1`, so the backend now sends `block_override` policies as such instead of downgrading them to `block`. Without a dialog tool, or with notifications off, the user gets the usual block notification.
- Linux: file DLP reports a document saved through a temporary file under the document's name (#337). Office suites and editors save by writing a temp file next to the document and renaming it onto it (LibreOffice `lu….tmp`, Office `~WRL….tmp`, GIO `.goutputstream-…`); such a file is now held for up to 2 seconds until its rename, so the event, the extension a policy matches and a quarantine see `plan.docx`, not the temp file. A temp file deleted before its rename is not reported (nothing of it is on the drive); one never renamed is judged under its own name. Nothing is skipped because of its name.
- Linux: file DLP can **block** copies to USB drives and network shares (#333, fail-safes #329). When a policy's action is `block` and the files module isn't audit-only, a copy program (`cp`, `mv`, `rsync`, `install`, `dd`, `tar` and the common file managers: Files/Nautilus, Nemo, Caja, Thunar, PCManFM, Dolphin, Konqueror, Krusader, Double Commander, Midnight Commander) that creates a file on a monitored drive or share is held while the agent scans the files it has open for reading; if one matches, the open fails with "Operation not permitted" and nothing is written. The event is `blocked`, with `correlation.method: open_file` and the source's hash and name (by evidence mode). Other programs, and files overwritten in place, are judged after the write as before (`on_close_violation`), so an editor that keeps an unrelated document open is never judged by it.
  - **It fails open.** Every held open gets exactly one answer; a timer allows it after `scan_timeout_ms` (at most 10 seconds); past 64 held opens, new ones are allowed at once; a decision that panics allows; stopping the agent allows everything held. The event loop never touches the file system, and a watchdog closes the permission group if the loop stalls anyway, which makes the kernel allow everything held; blocking then stays off, reported as `stopped:watchdog`, until the file hook restarts. The emergency switch (`dlp-files-off`) and audit-only turn it off.
  - Antivirus, indexers, thumbnailers and backup daemons are never held: only copy programs are judged, decided from `/proc` in the event loop. Backups to a USB drive with `rsync` are judged like any copy: list backup drives as trusted devices.
  - The DLP status's `files.blocking` reports its state and counters: `allowed`, `denied`, `timeouts`, `timeout_denied`, `overloaded`, `pending`.
  - **Cost**, measured on a 5.15 kernel: about 1.3 ms more per file a copy program creates (its source scanned in the sandboxed worker), about 0.15 ms per open by any other program on the drive.
- File DLP tells the user why (#336, part 1). When a file is blocked, removed after the write (`quarantine`/`delete`) or matches a `warn` policy, the user whose program did it gets a desktop notification with the policy's block message (detector names, never the matched values), the file name and the destination (the USB drive "KINGSTON"). Copying a folder gives one notification ("SentinelOps blocked 12 files"), and a file retried within a minute isn't counted again. Events gain `user_notified`: whether that user could be told (their session has a helper and notifications reach them). Overrides with a reason and exception requests come later.
- Notification readiness (#323; console Compliance-OS#623). The session helper checks whether a notification can reach its user and reports it as the session capability `notifications`: `supported`, `disabled:global`, `disabled:app`, `disabled:policy`, `dnd`, `unavailable:<reason>` or `unknown`. Windows reads the user's toast settings, Group Policy and the shell's quiet state (full-screen app, presentation mode); macOS the notification preferences for the app that posts them and a managed (MDM) setting; Linux `notify-send`, the session bus's notification server and GNOME/KDE Do Not Disturb. It is read at connect, every minute and just before each notification.
  - `notify-user` no longer reports "Shown" for a session where the system hides notifications: that session is listed as not shown, with why. Do Not Disturb counts as shown (kept in the notification center), with a note.
  - The inventory gains a top-level `sessions` (each helper's user, state and capabilities), so the console sees readiness on devices with DLP off too.
- Local administrator rights run natively, and a time-limited grant ends on the device even when it's offline (#388; backend Compliance-OS#715). The agent now handles the console's `local-admin-add` and `local-admin-remove` commands itself (older agents keep running the commands' scripts) and reports capability `local_admin_v1`. It behaves like the scripts: the Administrators group by SID on Windows (falling back to `net localgroup` for `AzureAD\` names), `admin` with `dseditgroup` on macOS, `sudo`/`wheel` with `gpasswd` on Linux; the same matching (local `bob` is never `CONTOSO\bob`); the same refusals (the built-in Administrator, system accounts, root, the agent's own account, the last enabled administrator); and the same one-line JSON result. Windows sign-out uses the Remote Desktop Services API rather than parsing `quser`.
  - **Offline expiry:** an add with `expires_at` is recorded in `local_admin_grants.json` in the config directory (locked down like `config.json`), and the service removes the rights at that time without the server, checking every 15 seconds and at start, so a deadline missed while the agent was down or the device asleep is handled at once. Setting the clock back doesn't extend a grant (the latest time seen and the process's monotonic clock both count), and a clock that reads earlier than the grant's start removes it. A failed removal is retried with backoff. A time-limited grant on someone who is already an administrator is refused, since its end would take away standing rights.
  - **Backup if the agent is stopped:** each grant also gets a one-shot OS task that runs `sentinelgo local-admin expire <grant_id>` at the end time: Task Scheduler as SYSTEM (run late if missed), a LaunchDaemon, or a systemd timer with `Persistent=true`. It's removed when the grant ends.
  - The inventory gains `admin_grants` (`grant_id`, `member`, `expires_at`, `state`: `active`/`removed`/`failed`, `removed_at`, `error`); removed grants are kept 7 days. `sentinelgo local-admin status` prints them.
  - The server doesn't send `expires_at` yet, so until it does the native commands add and remove like the scripts.
- File DLP: PDF files are now read (#327). The scan engine extracts the text of a PDF's pages, including objects packed in object streams (how Word and most tools save PDFs), Flate, ASCII85 and ASCIIHex streams, and fonts with a ToUnicode map (so text in embedded subset fonts, such as Calibri saved from Word, comes out as text). A damaged file still gives what it can, since objects are read in order without the cross-reference table. What it can't read is reported, never passed off as clean: an encrypted PDF is `unscannable:encrypted`, a PDF with no text at all (a scanned image; OCR is still out of scope) is `unscannable:unsupported_type`, and text in a font without a Unicode map, or a stream it can't decode, makes the result `truncated`. Decompression shares the archive limits (budget and compression ratio) against bombs. No new dependency.

### Fixed

- Inventory: a list the agent failed to collect (disks, GPUs, network adapters, peripherals, audio devices, printers, displays, local users) is now left out of the upload instead of being sent as `null`, so the console keeps the last good value (#387; console side Compliance-OS#641). A list that was collected and is empty is still sent as `[]`.

## [v4.0.5] - 2026-11-02

### Added

- File DLP copy correlation, part 1 (#334; backend Compliance-OS#570): the agent reads `modules.files.copy_correlation`. Unreadable settings fall back to the defaults, which keep today's behaviour, and are reported.
  - **What happens to a file found to violate a policy after it was written** (`on_close_violation`, Linux): `record` (the default), `quarantine` (moved to a root-only `dlp-quarantine` folder in the config directory, at most 1 GB, entries kept 30 days), or `delete`. It applies only where a policy's action is `block` (or `on_unscannable`/`on_timeout` say `block`); a `monitor` policy never touches a file. Before moving or deleting, the agent checks that the path still names the exact file it scanned, so a file swapped in meanwhile is left alone. The event says `quarantined` or `deleted`, or stays `monitored` if that failed.
  - **Audit-only records what it stopped:** the event's `would_have` is `quarantined`, `deleted`, or (for the upload proxy) `blocked`.
  - `scan_on_close: false` stops the Linux monitor.
  - The status reports what each method can do on this device in `capabilities.copy_correlation`. On Linux, `scan_on_close` is supported and `os_copy_events` is `unsupported:not_on_linux`; `untrusted_devices` and `process_taint` are supported too (below).
  - **Process taint** (`process_taint`, Linux, off by default): while a monitored drive or share is mounted, the agent remembers which files under `/home` each process opens (up to 32 per process, for `taint_window_seconds`, in memory; nothing is scanned at that point). When a file written to the drive can't be judged on its own (it's unreadable, or an archive), the agent checks the files its writer read just before (newest first, at most 8; reopened and checked to be the same file, then scanned like any file). If one matches, the event comes from it (`correlation: {method: taint, source_sha256, source_name}`, `verdict_source: correlation`), and the after-write action applies to the written file. A readable file that matches nothing is never judged by what its writer read earlier. Opens are watched by their own fanotify group, so a flood of them can't push out the drive's events. **Cost:** in a test with 100,000 opens while a drive was mounted, the workload took about 28% longer and the agent used about 5 µs of CPU per open, with no events lost.
  - **Untrusted USB drives** (`untrusted_devices`, Linux): with `read_only` or `block_writes`, a removable drive whose device neither the files module nor a removable-channel policy trusts is remounted read-only, so nothing can be written to it. Only that mount point changes, and its other flags (`nosuid`, `nodev`, `noexec`) are kept. One event per drive (`blocked`, `scan.status: not_scanned`, the device's ids), or `monitored` with `would_have: blocked` while audit-only. The agent makes the drive writable again when the setting goes back to `allow`, the device becomes trusted, the emergency switch is on, or monitoring stops; after a crash it stays read-only until plugged in again.
- File DLP uploads, phase 1 (#344): new `sentinelgo dlp proxy -hosts H1,H2`, a local HTTPS proxy for testing upload inspection by hand. A browser pointed at it, trusting the inspection CA it exports (`-ca-out`), has its uploads to the listed hosts (`*.example.com` for subdomains) decrypted and each uploaded file scanned with the cached policy's `file.upload` channel. A file that matches a `block` policy gets HTTP 403 with the policy's block message (unless the files module is audit-only), and the event names the destination host, never the URL. Everything else is tunnelled untouched. The inspection CA is generated on the device, and its key is a root-only file that never leaves it; host certificates live 24 hours. Real servers are verified against the system roots and verification is never skipped. The proxy listens on loopback only and never connects a client to a loopback, link-local (such as a cloud metadata service), unspecified or multicast address, checked on the address actually dialled. Upload bodies wait in a root-only spill directory that is emptied at start. Not yet run by the service: redirecting traffic to it (WFP, nftables, a Network Extension) comes in later phases.
- Linux: file DLP in audit-only mode for removable media and network shares (epic #324; #328, #329, #333). When the DLP policy enables `file.removable` or `file.network_share`, the agent watches USB sticks, SD cards and other removable drives (including LUKS-encrypted ones) and SMB, NFS and sshfs mounts. Each file written there is scanned, and a match is recorded as a `monitored` event with the file name (by evidence mode), type, size, hash, destination (volume label, USB vendor/product/serial, share host) and the program and user that wrote it. Nothing is blocked yet, whatever the policy's action.
  - **It can't hang the machine.** fanotify reports a file after it was written and closed, and the kernel never waits for the agent. If the agent falls behind, events are dropped and counted, never queued without limit.
  - **Files are parsed only in sandboxed workers** (`sentinelgo dlp-scan`), never in the root service. A worker runs as a dedicated `sentinelgo-scan` system account (no home, no shell; the service creates it the first time it starts workers, falls back to `nobody` if it can't, and `-uninstall` and `install.sh uninstall` remove it) in its own network namespace, with no new privileges, no file writes and no file access by path (Landlock). It reads only the file it is handed and returns findings, never text. A worker that doesn't answer in time is killed and replaced; repeated failures turn scanning off (`unsupported:scan_worker_failed`) instead of restarting forever.
  - Trusted devices and shares, and per-policy exceptions (apps, devices, shares), are honoured. A policy's `file_filters` narrow it to some file types (by extension or by detected type, so a renamed file still counts; each file inside an archive on its own) and sizes; a file outside every policy's size range isn't read at all. Filters the agent can't read are reported and the policy applies to every file. The same version of a file is scanned once per policy version. Files that can't be scanned, or time out, are recorded only when `on_unscannable`/`on_timeout` ask for it.
  - **Emergency switch:** creating `dlp-files-off` in the config directory (e.g. `/opt/sentinelgo/.sentinelgo/dlp-files-off`) stops file monitoring within seconds, without the backend; deleting it turns monitoring back on.
  - The DLP status reports each enabled file channel's capability (`supported`, `unsupported:fanotify_unavailable`, `unsupported:disabled_locally`, …) and a `files` block with the monitor's state and counters (scans, events, timeouts, dropped events, worker sandbox). Agents on other platforms report nothing new.
- File DLP groundwork (epic #324). Nothing is enforced on files yet, and nothing changes on devices. The DLP bundle now reads a `modules.files` section and file channels (`file.removable`, `file.network_share`, `file.upload`, `file.cloud_sync`) in the draft contract of #326. A `modules.files` the agent can't read is turned off and reported as a compile error, without affecting clipboard DLP. Defaults are audit-only and fail-open (`on_unscannable` and `on_timeout` are `allow` unless set to `block`), and a bundle with only file channels leaves DLP idle. New package `internal/dlp/filescan`, the scan engine (#327):
  - It detects a file's type from its content, not its extension.
  - It extracts text from plain text (UTF-8, UTF-16 with or without a byte order mark, Latin-1), CSV, JSON, XML, Word, Excel and PowerPoint files, OpenDocument and RTF. It also reads Microsoft sensitivity label names.
  - It scans the text in chunks that overlap, so a match across a chunk boundary is neither missed nor counted twice.
  - It opens zip archives entry by entry, with limits on depth, number of entries, total size and compression ratio against zip bombs.
  - Files it can't read are reported as `unscannable`, with a reason (`password_protected`, `rights_protected`, `too_large`, `unsupported_type`, `corrupt`), instead of being treated as clean. PDF, Excel 5/95 and Outlook `.msg` files have no text extractor yet and are reported as `unsupported_type`.
  - Legacy Office files are read too: Word, Excel and PowerPoint 97–2003 (`.doc`, `.xls` including number and formula cells, `.ppt`), each recognised as password-protected when it is. Files embedded in Office documents (other documents and OLE packages) are scanned as entries; an embedded object that can't be read, such as an equation, doesn't make the document unscannable.
  - A bounded verdict cache is keyed by the file's identity, size, times and policy version.

  File events gain `file`, `destination`, `process` and `scan` fields. In `masked` evidence mode only the file name is sent, never its path (#341). A test makes sure the scanner never logs, prints or opens files.
- macOS: the inventory has a new `mdm` block with the Mac's MDM state, so the console knows which Macs are enrolled, how, and in which MDM. It reports enrolled and user-approved, the enrollment type (`ade`, `profile`, `none` or `unknown`), supervision, the MDM server's host (never the full URL, which can carry tokens), whether that's this deployment's MDM (new optional config `mdm_host`), whether Apple Business Manager assigns the Mac to an MDM server, whether a Bootstrap Token is escrowed, and the serial number, hardware UUID and provisioning UDID (what Apple MDM identifies a Mac by; on Apple silicon it differs from the hardware UUID). The ADE lookup asks Apple's servers, so it runs only for Macs not enrolled through ADE, at most once a day. `profiles` now runs from `/usr/bin/profiles` instead of a PATH lookup. The agent reports capability `apple_mdm_state_v1` on macOS (#349).
- macOS: the `mdm` block also lists the settings an installed configuration profile enforces (`managed_settings`, e.g. `firewall`, `filevault`, `screen_lock`, plus the raw `profile_payload_types`), so the console can stop offering its own switches for settings MDM manages, and whether the agent has Full Disk Access (`grants.full_disk_access`, checked by opening the TCC database, which needs it even as root). Removing the MDM profile shows up as `enrolled: false` on the next inventory. New `sentinelgo mdm status [-json]` prints the device's MDM state for support (#353).
- New native task `mdm-enroll` (capability `mdm_enroll_v1`, macOS) gets a Mac enrolled in this deployment's MDM. A Mac that Apple Business Manager assigns to our MDM server re-enrolls through Automated Device Enrollment (`profiles renew -type enrollment`; macOS asks the user). Any other Mac gets its single-use enrollment profile from the backend (`agent_get_mdm_enrollment_profile`), which the console user's session helper opens in System Settings with a notification saying what to do, since macOS doesn't let an MDM profile be installed silently. A Mac enrolled in another MDM, or assigned to another MDM server in Apple Business Manager, is never touched. A user is shown the profile at most once a day unless the task sets `force`. The task waits up to two minutes for the enrollment to finish and then refreshes the inventory. Outcomes: `already_enrolled`, `ade_triggered`, `profile_presented`, `enrolled`; failures `other_mdm`, `no_console_user`, `ade_not_assigned`, `mdm_host_unknown`, `unsupported_os` (#350).
- First-boot enrollment: an agent installed from a generic package, with no `config.json`, registers itself with a single-use token instead of needing per-agent credentials baked into its installer. The token comes from `enrollment.json` next to where `config.json` goes (an installer can write it) or, on macOS, from MDM managed preferences (`com.sentinelgo.agent`: `EnrollmentToken`, `ServerURL`, `AnonKey`). The agent sends it with its serial number and provisioning UDID to the backend's `agent-enroll` function, saves the returned `agent_id` and `agent_secret` to `config.json` and deletes the used token file. On macOS, where the MDM can install the package before the profile with the token, the service stays up and retries until a token arrives; on other platforms a missing token fails startup as before. Installs that already have a `config.json` never enroll (#351).
- Windows: the inventory's `mdm` block now reports MDM state on Windows too: the edition and whether it can enroll in MDM (`eligible`, or `ineligible_reason` `home_edition`, `server` or `policy_blocked`, from `IsManagementRegistrationAllowed`), the active MDM enrollments (provider, server host, type `mdm_only`/`entra_auto`, state, UPN), whether one is this deployment's MDM or another one (`other_mdm`), and the OMA-DM device ID and SMBIOS UUID. Only enrollments with a discovery service URL count, since Windows keeps many non-MDM entries under `Enrollments` on every PC; `IsDeviceRegisteredWithManagement` confirms. Domain/Entra join stays in `identity_join`. The agent reports capability `windows_mdm_state_v1`, and `sentinelgo mdm status` shows the Windows fields (#355).
- Windows: the `mdm` block lists the settings an MDM enrollment enforces (`managed_settings`, e.g. `autoplay`, `screen_lock`, `removable_media`, `defender`, `software_update`, `bitlocker`, plus the raw `mdm_policy_areas`), so the console can switch those settings through the MDM instead of its own scripts. A policy counts only when its winning provider in `PolicyManager` is one of the device's MDM enrollments, so the provisioning policies every PC has don't. BitLocker recovery key escrow stays with the agent, since Windows can only back keys up to Entra ID or Active Directory; local admin password rotation is tracked in #361 (#359).
- Windows: new native task `mdm-sync` (capability `mdm_sync_v1`) starts an MDM session for this deployment's enrollment right away, so a queued MDM command doesn't wait for the device's next poll; it stands in for push notifications, which Windows MDM would otherwise need Microsoft's WNS for. It runs `deviceenroller.exe /o <enrollment> /c /b` (what the enrollment's own scheduled tasks run) and falls back to the enrollment's `PushLaunch` task. It only ever syncs our enrollment, never another MDM's, and coalesces repeated requests within 30 seconds (#357).
- Windows: `mdm-enroll` (capability `mdm_enroll_v1`) enrolls a PC in this deployment's MDM silently. The agent gets a single-use token from the backend (`agent_get_windows_enrollment`: discovery URL, UPN, access token) and calls `RegisterDeviceWithManagement` from the service, with no user involvement. If that fails, it opens the `ms-device-enrollment:` link in the console user's session (a new session-helper message, `open_url`, that opens only enrollment links), so they can finish in Settings. Home and Server editions, and PCs where policy blocks MDM, answer `ineligible`; a PC enrolled in another MDM is never touched. New task `mdm-unenroll` (capability `mdm_unenroll_v1`) removes this deployment's enrollment when the console asks; uninstalling the agent doesn't unenroll (#356).
- New `sentinelgo enroll -token TOKEN|- -server-url URL -anon-key KEY` saves a first-boot enrollment token for an agent installed from a generic package. Installers run it, e.g. a generic MSI's custom action with its `ENROLLMENT_TOKEN` and `SERVER_URL` properties, so the agent registers itself on its first start (#351). The token can be read from stdin, so it doesn't show in the process list; the file gets the same SYSTEM/Administrators-only (Windows) or 0600 permissions as `config.json`. An agent that's already configured ignores it (#358).
- Clipboard DLP policies can **warn**, a middle ground between monitor and block: the copy is left on the clipboard, and the user gets a notification that they copied sensitive data and that it was logged. The event is recorded as `warned`. When one copy matches several policies, block wins over warn, and warn over monitor. The notification text is the bundle's `modules.clipboard.warn_message` (default: "SentinelOps: you copied {{detector}}. This was allowed and logged.") and never includes the matched value. Copying the same text from the same app again doesn't warn again. The agent reports capability `dlp_warn_v1`; older agents skip a policy with an action they don't know, so the backend sends them `monitor` instead (#343).
- Desktop notifications show the SentinelGo icon. On Linux `notify-send` gets the icon installed at `/opt/sentinelgo/sentinelgo.png`; on macOS the icon is used when `terminal-notifier` is installed (otherwise notifications still go through `osascript`, without it); on Windows the icon is registered for SentinelGo's own app ID, and the binary carries the icon and version info. `install.sh` and `install.bat` copy the icon from the release bundle (#321).

### Fixed

- Windows: notifications were sent as Windows PowerShell, so they disappeared from the Action Center and were hidden when the user had turned PowerShell notifications off. They are now sent under SentinelGo's own app ID with the current toast template (#320).
- `notify-user` could list a user whose helper had shown the notification as unreached, and could race with the service stopping (#320).
- Linux: an sshd `Include` pattern that matched the file being read made the SSH settings collector read the same files over and over. Each file is now read once (#320).
- Windows: after a user signed out and back in, clipboard DLP and `notify-user` stopped working for them until the service restarted. The session showed `start_failed` and the clipboard `helper_not_connected`. All helpers shared one job object, and Windows binds a job to the session of its first process, so every helper for a later session was refused with "Access is denied". Each helper now gets its own job. A helper that can't start now reports why in the session's `last_error`, instead of only `start_failed`.

## [v4.0.4] - 2026-11-01

### Fixed

- Clipboard DLP never ran on Linux GNOME desktops with Wayland, the default on Ubuntu, Fedora and Debian. The clipboard showed `Not supported: no wl clipboard`, and installing `wl-clipboard` as that suggested would have made it open a window and grab focus 2.5 times a second, because GNOME has no data-control protocol. The agent now reads and blocks the clipboard over X11 itself, with no tools to install: on X11 sessions, and through XWayland on GNOME, KDE Plasma and wlroots desktops. It reacts to each copy as it happens instead of checking every 0.4 s, reconnects when XWayland restarts, and names the source app for X11 apps without `xdotool`. `wl-clipboard` is only used on Wayland without XWayland, and only when the compositor offers data-control (checked by asking the compositor, not by running `wl-paste`). The status reasons now point to what fixes them; see "Clipboard DLP Shows Not supported" in `installation-doc/INSTALLATION.md` (#315).
- A DLP channel that couldn't run when the policy arrived (a tool missing, the X server not up yet) only started with the next policy version or a helper restart. A channel that stopped with an error stayed stopped while the status said `running`. The session helper now checks again every minute, restarts a stopped channel with backoff, and reports each change to the console (#315).
- Linux: the session helper no longer runs twice in each GNOME or KDE session (one copy standing by). The autostart entry is now skipped where the systemd user unit starts the helper (#315).

## [v4.0.3] - 2026-10-30

### Fixed

- Clipboard DLP never started on macOS and Linux devices set up with `install.sh`: the installer (and, on Linux, the service install) made `/opt/sentinelgo` and the binary `0750`, but the per-user DLP helper runs as the signed-in user, who couldn't run it, so every session showed `start_failed` and the clipboard `helper_not_connected`. The installer now uses `0755` (root still owns both and is the only one who can write them; the config directory with the tokens is unchanged), and the service repairs existing installs on its own, adding read and execute for other users to the install directory and binary before it sets up the helpers. When a directory on the way is still closed to users, the session status says which one in `last_error` (#308).
- On macOS, a helper that refused the service's endpoint could be reported without `last_error`: it closed the connection at once, and macOS can't give the service the peer's credentials once the socket is disconnected, so the service couldn't tell whose helper it was. The helper now closes only its sending side and waits up to 2 seconds for the service to hang up, still sending nothing, so the service records `helper disconnected before hello`. This also fixes the intermittent `TestHelperExitsAfterUntrustedEndpoints` failure on macOS CI.

## [v4.0.2] - 2026-10-30

### Added

- Between full task polls, the agent asks every minute whether a task is queued for it (`agent_has_pending_tasks`, a read-only check) and fetches it at once. A command, an install or a DLP "Push now" now reaches the device within about a minute instead of at the next poll (5 minutes by default). Set `task_check_interval` in `config.json` to change it; a value at or above `task_polling_interval` turns it off. Against a server without the check, the agent keeps the regular poll and asks again an hour later.
- The DLP status now has a `state` field (`enforcing`, `no_policy`, `disabled_local`, `disabled_server`, `idle`), so a device that isn't enforcing no longer looks like one whose helper failed to start (#299).
- New native task `notify-user` (capability `desktop_notify_v1`): shows an admin's desktop notification to everyone signed in to the device, with a `title` (up to 64 characters), a `message` (up to 256) and a `level` (`info`, `warning` or `critical`). The task succeeds when at least one session shows it (`Shown to 2 sessions (alice, bob)`) and fails when nobody is signed in; the message isn't kept for later. To reach the user's desktop, the per-user session helper now runs whenever the agent runs, not only while DLP enforces; with DLP off it watches nothing and only shows notifications. Admin notifications aren't rate-limited like DLP's block notifications. The text is never logged (#301).

### Fixed

- Clipboard DLP could stay off on macOS after a self-update until the user logged out: a helper whose job launchd had loaded but wasn't running was taken as started, and a failed restart (`launchctl kickstart -k` timing out) wasn't retried as a restart. The agent now checks that the helper runs and starts it if not, keeps retrying a failed restart, and falls back to unloading and reloading the job when `kickstart -k` fails. On macOS and Linux, sessions without a connected helper are now reported as `starting`, `restarting` or `start_failed` with `last_error`, as on Windows, and the clipboard capability says why it isn't covered: `dlp_not_enforcing`, `helper_not_connected` or, only when nobody is logged in, `no_user_session` (#299).

## [v4.0.1] - 2026-10-29

### Fixed

- Clipboard DLP never ran on Windows: the session helper couldn't verify the service's pipe, because it queried the service process, which a user can't do for a LocalSystem service. It now checks the pipe's owner (SYSTEM or Administrators) instead, and the service creates the pipe owned by SYSTEM. A helper that keeps refusing the endpoint now exits after 5 attempts, so the device shows `restarting` instead of `starting` forever. Sessions without a connected helper report why in a new `last_error` field of the DLP status (#292).

## [v4.0.0] - 2026-10-29

### Added

- Groundwork for clipboard Data Loss Prevention (DLP): a new `internal/dlp` subsystem the service starts at boot, and a `dlp_enabled` setting in `config.json` (default `true`). DLP stays off until the server sends a policy that enables it; `dlp_enabled: false` turns it off on that device whatever the server says. Nothing is enforced yet: watching the clipboard comes in later releases (#258).
- DLP detection engine (#259), not yet wired to a channel. It finds secrets with the [betterleaks](https://github.com/betterleaks/betterleaks) ruleset (v1.9.0, 454 high and medium confidence rules), embedded as data and run without network access; personal data (card numbers with a Luhn check, IBANs with a mod-97 check, US SSN, UK NINO and NHS numbers, and opt-in email, phone and country IDs) with [alcatraz](https://github.com/hoophq/alcatraz); and policy-defined regex and keyword rules. Matches are only reported masked (at most the first and last 4 characters) with a SHA-256. `scripts/update-dlp-rules.sh` regenerates the ruleset from a pinned betterleaks tag. It adds about 0.4 MB to the binary.
- DLP policy sync (#260): when `dlp_enabled` is on, the agent polls `agent_get_dlp_policy` every `poll_interval_seconds` (1 minute to 1 hour, default 5 minutes, plus jitter) and keeps the last policy in `dlp_policy.json` next to `config.json` (owner-only; SYSTEM and Administrators on Windows), so it applies at boot before any network call, and an org-wide off stays off after an offline restart. A failed poll keeps the last policy. With each poll the agent reports what it applied (version, supported detectors, rules it couldn't compile, channel capabilities), sending the report only when it changed. A policy with a newer `schema_version` is not applied and is reported instead; one bad rule is skipped and reported while the rest stay active.
- DLP evidence (#261): each flagged copy becomes an event with the policy, action, user, session, source app, masked findings, content length and SHA-256 (an excerpt only when the policy's evidence mode is `full`; with `none`, no masked values). Events are queued in `sentinelgo_dlp.db` next to `config.json` and uploaded every minute through `agent_enqueue_dlp_events` in batches under 1 MB, then deleted once the server has queued them. The same copy under the same policy within 60 seconds raises `repeat_count` instead of adding an event. An offline device keeps at most 10,000 events (20 MB), dropping the oldest and counting the drops. Clipboard content is never logged.
- DLP session helper (#262): the hidden `sentinelgo dlp-session` command runs in a user session, connects to the service over a local named pipe (`\\.\pipe\sentinelgo-dlp`, Windows) or Unix socket (`/var/run/sentinelgo/dlp.sock`), receives the policy, runs the DLP channels and sends events back. The service takes the user and session in each event from the operating system, not from the helper, and the helper only takes policy from the agent's own account (or its own user). When the service is unreachable the helper keeps enforcing the last policy and reconnects. It takes no process lock, reads no credentials and logs to its own file in the user's cache folder. Launching helpers automatically per session comes with the per-OS launchers; until then the service serves the endpoint and a helper can be started by hand.
- DLP on Windows (#263): the service starts one session helper in every active interactive session (console, RDP, fast user switching), as that session's user and without a window, and never in session 0. A helper that exits is restarted with backoff (shown as `restarting` in the status), one whose session ends is stopped, and all of them are stopped when DLP turns off. Helpers run in a job object that ends them with the service, so they never outlive it and a self-update can always replace the binary.
- Clipboard DLP on Windows (#264): the session helper watches the clipboard (event driven, no CPU while idle) and checks copied text against the clipboard policies. A `monitor` policy records an event; a `block` policy replaces the content with the policy's message (for example "Blocked by SentinelOps: credit card") within tens of milliseconds, before it can be pasted, and records the event. Events name the app the content came from, and a policy's exempted apps are skipped. With `ignore_concealed`, copies that password managers mark as secret are ignored. Known gap: Windows clipboard history (Win+V) and cloud clipboard keep what was copied before it was blocked; disable them by Group Policy where DLP matters.
- `sentinelgo dlp status` shows the local DLP state: the local switch, the cached policy (version, when it was cached, the org switch, each policy and any rule that couldn't be compiled), supported detectors, each channel's capability and the evidence queue. `-json` prints it as JSON. `sentinelgo dlp test` runs the cached policy against a file or standard input and prints the policies and detectors that match, with masked values only, and whether the copy would be blocked. Both work offline. `-debug-dump` includes the DLP state (#269).
- Native task `dlp-sync-policy` ("push policy now", also accepted as `dlp_sync_policy`): the agent polls for its DLP policy at once instead of at the next poll, applies it, and reports the applied version and DLP state in the task result. On a device with `dlp_enabled: false` the task fails with that reason (#271).
- DLP on Linux (#267): while DLP enforces, the service installs a systemd user service (`sentinelgo-dlp.service`, started with each graphical session) and an XDG autostart entry for desktops without `graphical-session.target`, and starts the session helper for users already logged in to an X11 or Wayland session. It removes both when DLP turns off, and restarts running helpers once after the agent starts so they use the updated binary. Headless servers start no helper and report the clipboard as `unsupported:no_graphical_session`. Only one helper runs per user session on every OS, and the status reports the clipboard capability the helpers see.
- DLP on macOS (#265): while DLP enforces, the service installs a LaunchAgent (`/Library/LaunchAgents/com.sentinelgo.dlp.plist`) that runs the session helper in every GUI (Aqua) login, never in SSH-only sessions, and loads it for users already logged in (including fast user switching). launchd restarts a crashed helper. The service restarts running helpers once after it starts, so they use the updated binary, and when DLP turns off or the agent is uninstalled it unloads the agent and removes the plist.
- Clipboard DLP on Linux (#268): the session helper checks the clipboard every 0.4 s with the desktop's clipboard tools: `wl-paste`/`wl-copy` on Wayland, `xclip` (or `xsel`) on X11. It records and blocks copies like on Windows, ignores copies a password manager marks as secret (`x-kde-passwordManagerHint`) when the policy says so, and names the source app on X11 when `xdotool` is installed. Where it can't work, the status says why instead of enforcing nothing: `unsupported:wayland_no_data_control` (Wayland compositors without the data-control protocol, such as GNOME), `unsupported:no_wl_clipboard` or `unsupported:no_xclip_or_xsel` (tool not installed), `unsupported:no_graphical_session`.
- Clipboard DLP on macOS (#266): the session helper checks the pasteboard's change counter every 0.25 s and reads the text only when it changes (no cgo; AppKit is called through the Objective-C runtime). It records and blocks copies like on Windows, marks its placeholder so clipboard managers skip it, ignores copies password managers mark as concealed, transient or auto-generated (nspasteboard.org types) when the policy says so, and names the frontmost app (name, bundle ID and path) as the source. Whether recent macOS versions show a pasteboard-access alert for the helper is still to be checked on hardware.
- DLP desktop notification (#270): when a copy is blocked, the user also gets a desktop notification with the policy's `notify_message` (default "SentinelOps blocked sensitive data on your clipboard: {{detector}}"): a toast on Windows, Notification Center on macOS and `notify-send` on Linux. At most one shows every 10 seconds. The text is passed to these tools as data, never as script or shell input, and a notification that can't be shown never affects the block.
- macOS: the software inventory includes each app's bundle ID (such as `com.tinyspeck.slackmacgap`) even when Spotlight indexing is off, or Spotlight couldn't be queried. The agent then reads it from the app's `Info.plist`. The server needs the bundle ID to tell Mac App Store apps apart and to link them to App Catalog apps (#249).
- Network exposure: each risky service the host firewall lets in now says whom it lets in: `remote_scope` is `any`, `local_subnet`, `specific` (with the addresses in `remote_addresses`, up to 10) or `unknown`. `on_public_address` marks a service on a public IP address. On Windows this comes from the allow rules' remote addresses (Windows' File and Printer Sharing rules usually allow only the local subnet), on Linux from the ufw rule's source or the firewalld zone's or rich rule's source, and a firewall that's off counts as `any`. The agent reports the `exposure_scope_v1` capability (#251).

### Changed

- Network exposure has a new **Critical** level, for a risky service let in from any address on a public IP address. A service let in only from the local subnet or listed addresses is now Medium instead of High, and the recommendation says whom it's let in from (#251).
- Windows: firewall allow rules limited to an interface (such as Wi-Fi only), an interface type or a Windows service now count only for connections on that interface, or for the process hosting that service. Before, they counted everywhere, so some services were reported as reachable when they weren't (#251).

### Fixed

- DLP (review follow-ups to #258, #259, #260): a long line of placeholder tokens could hide a real secret after it, and a custom pattern that can match empty text could hide a later match (the per-rule cap now counts only real findings). Base64 JWTs are reported as the whole token instead of one claim. `secrets.all` with a `min_count` counts a token matched by two rules once. A policy whose content changed under the same version is recompiled. `max_scan_bytes` is capped at 4 MB. The DLP status says `stopped` after shutdown even when DLP was off locally.
- DLP (follow-up to #259): the embedded secrets ruleset no longer contains key-shaped strings. betterleaks deny-lists some publicly known Google API keys so they aren't reported; the generator now stores such literals hex-encoded, with the same effect.
- Network exposure (follow-up to #251, from the review of #255): a service is rated Critical only when the firewall lets it in on a network that has a public address. On Windows, a rule for the private network only no longer makes it Critical because another network has a public address (Linux accepts traffic for any of its addresses on any interface, so a ufw or firewalld rule limited to one interface still counts), and an IPv6-only socket no longer counts the host's public IPv4 address. Special-use ranges (benchmarking `198.18.0.0/15`, documentation, reserved) don't count as public. A source of `0.0.0.0/0` or `::/0` is `any`, not `specific`. Windows' `DefaultGateway` keyword is `specific`, not `any`. A firewalld zone bound to an interface as well as sources lets in any address. An allow whose ufw profile or firewalld service can't be read now adds whom it may let in to the scope (`unknown` when that's anyone) instead of being ignored. A service whose firewall state couldn't be verified is no longer described as "allowed in from any address", and a service on two networks is listed once with both profiles.
- Linux SSH (follow-up to #250): a quoted `Include` in `sshd_config` is followed, and an `Include` outside `/etc/ssh` is skipped. When there's no sshd binary or config at the standard paths but the `ssh` or `sshd` unit is running, the settings are `Unknown` instead of `Not installed`. The settings are sshd's global ones; a `Match` block's overrides aren't reported.
- Linux: SSH root login, password authentication and key authentication no longer show as Unknown on stock Ubuntu and Debian hosts. The agent reads the settings sshd actually uses (`sshd -T`), and when that fails it parses `sshd_config` the way sshd does: it follows `Include` files such as `sshd_config.d/50-cloud-init.conf`, keeps the first value of a setting, ignores `Match` blocks and uses OpenSSH's defaults for settings that aren't set. `PermitRootLogin forced-commands-only` and `without-password` now count as Disabled. A device without an SSH server reports "Not installed". Hosts that never set `PasswordAuthentication` now show it as Enabled, which is OpenSSH's default, so the console starts recommending to disable it (#250).

## [v3.7.2] - 2026-10-27

### Added

- The agent sends inventory right after a system command's script has run (USB storage, autorun, BitLocker, hostname, package install, OS update and the other console toggles and policies), instead of waiting for the next scheduled inventory report. Several system commands in one batch share one sync, which runs after every task's status is reported. It needs the backend to send `command_kind` with each task (sentinel-ops#403); until then nothing changes. A `native` command this agent version doesn't implement now fails with "not supported by this agent version" instead of "no script found for platform" (#231).

### Fixed

- The agent's single-instance lock is now held by the operating system (a share-deny handle on Windows, `flock` on Linux and macOS) instead of trusting the PID written in the lock file. The OS releases it however the agent exits (self-update, `-stop`, kill, crash, power loss), so a leftover lock file can no longer stop the service from starting. On Windows the service could stay down for good with "Error 1: Incorrect function" once another process reused the PID in a stale lock file. The lock now lives at `C:\SentinelGo\.sentinelgo\sentinelgo.lock` on Windows (it was under the account's profile, e.g. `systemprofile`), and the service and `-run` use the same lock, so they can't run at the same time. A failed Windows service start is written to the Event Log and reported as a service-specific exit code in `sc query`: 2 already running, 3 lock file error, 4 invalid config, 5 other startup failure (#242). `sentinelgo -run` exits with the same code (2 or 3) when it can't take the lock, instead of exiting 0 without starting.
- A system command whose script never started (its interpreter, such as `pwsh` or `zsh`, isn't installed, or the process failed to launch) no longer triggers the inventory sync after the batch.

## [v3.7.1] - 2026-10-23

### Added

- `.ps1` task scripts run on macOS and Linux under PowerShell 7, as `pwsh -NoProfile -NonInteractive -File <script> -PayloadPath <payload>`, the same arguments as on Windows. A command with a single cross-platform `.ps1` in its `all` slot now runs on every OS. The agent adds `script_pwsh_v1` to its inventory capabilities only when `pwsh` is installed, and checks again on every inventory report. Without `pwsh`, a `.ps1` task fails with "PowerShell (pwsh) is not installed on this device" instead of an exec format error (#222).
- `network_exposure_access.risky_services` in the inventory payload: each commonly attacked service listening on a non-loopback address, with `name`, `port`, `protocol`, `address`, `scope` (`all` for a wildcard bind, `interface`, or `unknown`), `process_name` and `firewall`. The catalogue is SMB (139, 445), NetBIOS (137–138/udp), RDP, WinRM, SSH, Telnet, FTP, VNC (5900–5906), MSSQL, MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, the Docker API, Kubelet and SNMP. `firewall` says whether the host firewall lets inbound connections reach the service: `allowed`, `blocked`, `disabled` or `unknown`. Windows evaluates the inbound rules in force (local and Group Policy) against the profile of each connected network, and lists the profiles that let the service in as `reachable_profiles`. A service bound to one interface's address is checked against that network's profile only, and an incomplete rule set gives `unknown`. Linux evaluates ufw rules (IPv4 and IPv6 separately, with interface- and destination-scoped rules applied only where they reach) or firewalld zones (a service bound to one interface gets its zone and the source zones). macOS reports `disabled` when the Application Firewall is off and `blocked` when it blocks all incoming connections. `firewall_security.network_profiles` lists the firewall profile (Domain, Private or Public) of each connected network on Windows (#221).
- Who administers and uses the device, in the inventory payload (#223):
  - `local_admin_members`: every member of the local administrators group, with `name`, `sid` (Windows), `source` (`local`, `domain` or `entra`) and `principal_class` (`user` or `group`). On Windows this is the Administrators group, found by its SID, so domain users and groups and Entra ID principals are included. When `Get-LocalGroupMember` fails on an unresolvable Entra SID, the agent reads the group through ADSI. On macOS it is the `admin` group; on Linux, the `sudo`, `wheel` and `admin` groups, including directory users and groups seen through `getent`, and accounts (directory ones too) whose primary group is one of them.
  - `signed_in_users`: the interactive sessions, with `username`, `session` (`console`, `rdp`, `ssh` or `terminal`) and `since`. Windows reads them from the Remote Desktop Services API and also reports `domain` and `state` (`active` or `disconnected`). macOS and Linux read `who`.
  - `last_signed_in_user`: from LogonUI on Windows, the login window on macOS and `last` on Linux.
  - `identity_join`: `type` (`workgroup`, `domain`, `entra` or `hybrid`) with `domain`, `tenant_id` and `tenant_name` where they apply, from `dsregcmd /status` on Windows, `dsconfigad` on macOS and `realm list` on Linux.
  
  A list the agent couldn't read is sent as `null`, and an empty one as `[]`. The agent advertises the new `users_inventory_v2` capability.
- macOS reports `last_logon` for local accounts, from the login records (`last`). It is left out for an account with no record, since the records are rotated (#223).

### Fixed

- Linux UFW firewall evaluation accounts for multiple active network interfaces. A deny rule on one interface (e.g. `eth0`) only blocks all traffic when it's the only active interface. When multiple interfaces are up (ethernet + WiFi, VPN, etc.), a deny on one doesn't decide the verdict for traffic arriving on another. The exposure verdict now reflects which connections can actually reach the socket (#221).
- Linux UFW firewall evaluation detects IPv6-only sockets. A socket on `::` is treated as IPv6-only when the same port also has an IPv4 wildcard socket (Linux refuses that pair unless the IPv6 one is `IPV6_V6ONLY`). Otherwise it's still assumed dual-stack, since `net.ipv6.bindv6only` is only a default that a socket can override, so exposure is never understated (#221).
- Linux firewalld evaluation applies the default zone to a service listening on every address whenever a network interface isn't bound to a zone, since firewalld sends that interface's traffic to the default zone. A service the default zone opens was reported `blocked` when another zone was active (#221).
- Windows firewall evaluation honours "block all incoming connections" (`AllowInboundRules` off): allow rules no longer make a service `allowed` on that profile (#221).
- Windows firewall evaluation reads each rule's local and remote addresses. An allow rule for one local address no longer counts for a service bound to another. A block rule decides only when it covers every connection to the service: from any remote address, to the service's address, and for its program. A block from one subnet, or a block for one program when the listening process is unknown, no longer reports a reachable service as `blocked` (#221).
- macOS reports the Application Firewall as enabled when it blocks all incoming connections (state 2). The firewall was reported off, and every risky service `disabled`, instead of `blocked` (#221).
- Windows reports its built-in Administrator, Guest, DefaultAccount and WDAGUtilityAccount in `local_users`, with `is_builtin: true`, instead of leaving them out. An enabled built-in Administrator is what compliance checks look for. They are found by RID (500, 501, 503, 504), so a renamed Administrator is still flagged. Setup's `defaultuser*` sandbox accounts are still left out (#223).
- Network exposure is rated by the risky services a device exposes, not by how many sockets are bound outside loopback. A stock Windows 11 device used to be rated High for its mDNS, WS-Discovery and RPC listeners. `network_exposure_level` is now High when a risky service can be reached (or the agent can't tell), Medium when every risky service is blocked by the host firewall, and Low when there are none. Medium no longer costs the posture-score point. The recommendation names the services, e.g. "Close or firewall SMB (445/tcp), RDP (3389/tcp)" (#221).
- Listeners on loopback are never counted as exposed. `127.0.0.0/8` (e.g. systemd-resolved on `127.0.0.53`), `::1` and IPv4-mapped loopback addresses used to count toward `publicly_bound_ports`. SSH or WinRM bound to loopback was also reported in `open_administrative_ports` and `remote_access_services`. `open_administrative_ports` now lists the ports of `risky_services` (#221).
- The exposure analysis covers every listening socket. Only the `listening_ports` list sent in the payload is capped at 200, so a risky service listed after the cap is no longer missed on a busy host (#221).
- `.bash` and `.zsh` task scripts on macOS and Linux run with `bash` and `zsh`, like `.sh`, instead of being executed directly. They no longer fail when the console's prepended lines push the shebang off line 1. `zsh` must be at a fixed system path; without it a `.zsh` task fails with "zsh is not installed on this device" (#222).

### Security

- The Linux firewall probes run `firewall-cmd`, `iptables` and `nft` from fixed system paths instead of searching `PATH`, where a writable directory could substitute them while the agent runs as root.

- Built with Go 1.26.10, which makes `crypto/x509` distrust compromised intermediate certificates (GO-2026-6809). This affects every TLS connection the agent makes to the backend.

## [v3.7.0] - 2026-10-20

### Added

- Publisher, install date, size and architecture for each item in the software upload, as `publisher`, `install_date` (RFC 3339), `size_bytes` and `architecture`, plus `bundle_id` for macOS apps. Windows reads them from the uninstall keys (32-bit programs are those under `Wow6432Node`) and from `Get-AppxPackage`, where the install date is the creation time of the package's folder. macOS reads the signing certificate and `arch_kind` from `system_profiler`, the date added, size and bundle ID from Spotlight, and the tap and install time from `brew info`. Linux reads dpkg's maintainer, size and architecture (the install date is the time of the package's file list), rpm's vendor, size, install time and architecture, the snap publisher with the date and size of the installed revision, and the flatpak origin and architecture. `architecture` is one of `x64`, `x86`, `arm64`, `arm`, `universal` or `noarch`. A value the platform doesn't have is left out (#209).

### Fixed

- Debian and Ubuntu devices report their installed packages. The `dpkg-query` format had no line separator, so the whole package list arrived as a single malformed entry. Packages that were removed but still have configuration files are not reported (#209).
- A deb or rpm package installed for two architectures (e.g. `libc6` for amd64 and i386, `glibc` for x86_64 and i686) is reported once per architecture, as `name:arch`, instead of one overwriting the other (#209).
- Flatpak apps whose name contains a space are reported with their full name and version. The columns were split on whitespace instead of tabs (#209).

## [v3.6.1] - 2026-10-20

### Added

- Measured power draw in `power_telemetry`, where the device reports one. A laptop running on battery reports its battery's discharge rate: `/sys/class/power_supply` on Linux, WMI `BatteryStatus` on Windows (read in-process, no PowerShell) and `ioreg` on macOS. Apple Silicon and T2 Macs also report the adapter's power to the system while on AC and not charging. The window adds `on_ac_samples`, `measured_samples`, `measured_watts_avg` and `measured_source` (`battery` or `apple_system_power`). Readings taken while charging aren't counted, because they include the charge current. Values outside 0–500 W are dropped. Desktops, VMs and non-Apple laptops on AC send no `measured_*` fields (#199).
- AutoRun/AutoPlay and application-control state in the inventory payload, for the server's CIS, ISO 27001 and NIST CSF checks. `security_info.autorun` reports `autorun_disabled` and `autoplay_disabled` on Windows, from the AutoRun policies and each signed-in user's AutoPlay setting. `security_info.application_control` reports the strongest product and its mode (`enforced`, `audit` or `off`): WDAC and AppLocker on Windows, Gatekeeper on macOS and fapolicyd on Linux. WDAC is read from its user-mode status, because the kernel-mode status also counts Windows 11's built-in driver blocklist. AppLocker rules count only while the Application Identity service is running. A value the agent can't read is left out (#178).
- Average CPU usage in the inventory payload, for the server's device energy estimate. Each upload carries a `power_telemetry` object covering the whole time since the previous successful upload: `window_start`, `window_end`, `samples` (agent-info ticks in the window, roughly the time the machine was awake) with `sample_interval_seconds`, and `cpu_usage_avg_percent`. The average comes from CPU time counters read on every agent-info tick, including ticks that don't upload. A failed upload keeps adding to the window, so no time is lost. The object isn't part of the change check, so inventory isn't uploaded more often. It is left out until the first interval after the agent starts has completed (#198).

### Security

- Errors from the backend are written to the agent's log with line breaks removed, so a crafted server response can't add forged lines to the log (CWE-117). This covers sign-in, token refresh, task polling and execution, and audit log upload errors.

## [v3.6.0] - 2026-10-15

### Added

- Every partition of every disk in the inventory payload, as `disks[].partitions[]`, with the disk's `disk_number`. Each partition reports its number, type (EFI, MSR, Recovery, Basic or the platform's type name), drive letter, mount point, label, volume GUID, file system, size, free space, boot/system flags and its own encryption state (`full`, `partial`, `none`, `encrypting`, `decrypting` or `unknown`) with provider, method, protection status and progress. Windows lists all partitions, lettered or not, from `Get-Partition` and matches them to `Get-BitLockerVolume`; Linux reads the `lsblk` tree, so a LUKS partition and the file system inside it are reported together; macOS reads `diskutil` and reports each APFS volume with its FileVault state. A BitLocker volume reports its RecoveryPassword protector id as `key_protector_id` so the server can link it to an escrowed key; the recovery password itself is never collected. Partition data previously came from the server's `disk-partition-inventory` script (#179).

### Fixed

- A BitLocker volume that is fully encrypted but has protection suspended (common during Windows updates and firmware changes) no longer reports the disk's `encryption_status` as `disabled`. The disk-level status now comes from whether the OS or data volume is actually encrypted (`VolumeStatus`), not from `ProtectionStatus`, and a Windows install without the BitLocker module (Windows Home) reports `unknown` instead of `disabled`. On Linux, a disk is no longer reported as encrypted just because some other disk has an open dm-crypt mapping (#179).

### Security

- Release binaries are built with Go 1.26.9 instead of 1.26.0. Go 1.26.0's standard library has 28 known vulnerabilities that the agent's code can reach, among them IPv6 host parsing in `net/url` and certificate name-constraint checks in `crypto/x509`, which the updater and Supabase client use. `go.mod` now names the toolchain (`toolchain go1.26.9`), so local builds use it too. CI missed these because govulncheck ran with the latest Go (1.27) instead of the version releases are built with; it now runs with the release Go version (#183).
- Releases can no longer ship a vulnerable Go toolchain or dependency unnoticed. The release workflow scans every built binary with `govulncheck -mode=binary` and stops before signing if any reachable vulnerability is found. Each binary records the Go that built it, so this works whatever the CI setup. A weekly scan also checks `main` and the latest published release, and opens an issue when it finds something. The Go version is now set only in `go.mod`, so builds and scans can't use different versions.

## [v3.5.1] - 2026-10-14

### Added

- Compliance telemetry in the inventory payload, for the server's compliance checks: `security_info` now reports `screen_lock`, `password_policy`, `auto_login_enabled`, `guest_account_enabled`, `remote_access`, `patching`, `audit_logging`, `time_sync` and `backup`, and each `local_users` entry adds `is_enabled`, `last_logon` and `password_last_set`. All of these keys are optional: a value the agent can't read is left out, so the server shows that check as unknown instead of failing it. Settings that only suggest an answer are left out too: a Windows backup agent whose service starts manually, Windows Update or time sync whose settings couldn't be read, and a screen-lock timeout when one of the idle or lock-delay settings couldn't be read. Windows reads them from the registry, `secedit`, `auditpol`, Windows Update and `Get-LocalUser`; macOS from `pwpolicy`, `sysadminctl`, the login window, Software Update and Time Machine settings; Linux from PAM, `/etc/shadow`, `lastlog`, display-manager config, systemd units, the package manager, auditd and the time daemon (#172).

### Changed

- Windows `critical_kbs_missing` matches Security and Critical updates by category ID instead of by category name, so it also works on Windows installs in other languages. The Windows Update search now runs once per collection and also feeds `patching.missing_updates` (#172).

### Fixed

- macOS compliance collection range-checks the integers it reads from property lists (password-policy parameters, screen-saver idle time, password delay). An out-of-range value is now treated as unreadable instead of overflowing when converted (#176).

### Security

- The OS info collectors run system tools from their fixed install paths (`internal/binpath`) instead of looking them up in `PATH`, so a writable `PATH` directory can't substitute a tool while the agent runs as root or SYSTEM (CWE-426/427). This now covers the compliance probes and every other tool `binpath` knows, including programs started through `runuser`, `env`, `sudo` and `launchctl asuser`. A known tool that isn't installed at its fixed path is skipped, and is no longer looked up in `PATH` (#172).

## [v3.5.0] - 2026-10-13

### Added

- `docs/assurance-case.md`: the security assurance case (requirements, threat model, trust boundaries, secure-design principles and the weaknesses countered).
- `ROADMAP.md`: what's planned for the next releases and beyond.
- Coding standards and code review sections in `CONTRIBUTING.md`.
- OpenSSF Best Practices badge in the README.
- `internal/artifact`: downloads the files a task needs (such as installer packages) from Supabase Storage with the agent's own token, streaming them to disk while checking the exact size and SHA-256. A file that doesn't match is deleted. Downloads retry on network errors and 5xx, recover once from an expired token, abort when no data arrives for 2 minutes, and check free disk space first (#136).
- Script tasks can carry `artifacts`: files such as installer packages that the agent downloads and verifies before the script runs. The script finds them through `SENTINEL_ARTIFACT_<ID>` environment variables and the `artifacts` key in `payload.json`. If any file fails verification, the script doesn't run and the task note names the artifact. Artifacts are kept in the local task database, so a restart between polling and execution doesn't lose them. Every script task now also gets `SENTINEL_TASK_ID`, `SENTINEL_TASK_DIR` and `SENTINEL_ARTIFACTS_DIR` (#137).
- The inventory payload lists the task features the agent supports (`capabilities`: `script_inline_body_v1`, `task_artifacts_v1`), so the backend won't send installer tasks to agents that can't run them. `sentinelgo -version` prints the list (#138).
- Script tasks report a structured result next to the note: the script's exit code, plus anything the script writes as a JSON object (up to 16 KiB) to the file named by `SENTINEL_RESULT_FILE`, such as `reboot_required`. The agent always sets `exit_code` itself. Older backends without the new `p_result` parameter keep working: the agent retries once without it and stops sending it. The result is kept locally, so a report retried after a network failure still carries it (#140).

### Changed

- README redesigned for first-time visitors: a header banner, what SentinelGo does and collects at a glance, a three-step quick start, and configuration, CLI and build details folded into expandable sections.
- Release binaries are reproducible: builds use `-trimpath`, and the installer and release scripts are committed as executable so CI builds from an unmodified tree. Anyone can rebuild a release and compare it with `SHA256SUMS`; see "Reproducing a release" in `RELEASE.md`.
- CI runs the test suite with the Go race detector.
- `SECURITY.md` corrected to match the code: release signatures are verified (not "planned"), updates come from Supabase rather than the GitHub API, credentials are protected by file permissions rather than an OS credential store, and the CI controls list is complete. Adds a "What to expect" section on what SentinelGo does and doesn't protect against.
- `docs/08-project-overview.md` updated to the current package layout.
- A failed task whose payload sets `"retry_on_failure": false` is no longer retried automatically. Installers use this so a failed install isn't downloaded and run again after the user has already seen the failure. Tasks without the key retry as before (#139).
- Task notes are capped at 64 KiB: the first 8 KiB and the last 56 KiB of the output, with a marker showing how much was cut. A `SENTINEL_REBOOT_REQUIRED` line is always kept. Script output is collected in bounded memory instead of being held in full (#139).
- On Linux, environment variables the agent passes to a task script now reach it when the script runs through `sudo` (#139).

### Removed

- `docs/09-system-architecture.md`, `EXECUTION_FLOW.md` and `process_flow.md`, which `docs/08-project-overview.md` had superseded and which described components that no longer exist.

### Fixed

- Tasks whose script is sent inline (`scripts.<os>.body`, no storage path) now run. Previously every policy-triggered app install failed with `no script found for platform`. Inline filenames are checked so a server value can't write outside the task's temp directory, and empty or over-10 MiB bodies fail the task (#135).
- A task that failed while the agent was offline is no longer retried before its failure reaches the server. Previously the retry reset it after 5 minutes, before the pending report was sent, so the server never saw that attempt's status and output.

### Security

- Windows: local account names and network adapter names are now quoted safely before being passed to PowerShell. Previously, a local account whose name contained `$(...)`, or an adapter name containing a quote, would have run as a command with the agent's SYSTEM privileges. Creating such an account or renaming an adapter requires administrator rights.

## [v3.4.0] - 2026-10-09

### Added

- Project website at <https://brainstation-23.github.io/SentinelGo/>, published from `site/` by GitHub Pages.
- This changelog. Release notes are now taken from it instead of being generated from commit messages.
- `scripts/changelog` tool (`-check`, `-extract`, `-release`, `-latest`) and CI check: pull requests must add a changelog entry unless labelled `skip-changelog`.
- FOSSA license scan status badge in the README.
- `GOVERNANCE.md`: roles, how decisions are made, how to become a maintainer, and how the project continues if the maintainer is unavailable.

### Changed

- One-click releases: **Trigger Release** moves the `[Unreleased]` entries under the new version in a "Release vX.Y.Z" pull request that merges itself once checks pass, and the new **Tag Release** workflow tags `main` when it merges. A dry-run option shows the release notes first.
- `RELEASE.md` rewritten to describe the current release process.
- `CHANGELOG.md` and `RELEASE.md` are linked from the README.

### Removed

- `RELEASE_NOTES.md` and `RELEASE_PROCESS.md`, which described an outdated process and release.

### Fixed

- `-agent-info-update` reports a payload the backend rejected as a failure instead of success.
- Scheduler: the last-run time is read and written atomically, and tasks can no longer be added after the scheduler has started.
- Shutdown stops the task manager before closing its store, so in-flight tasks no longer write to a closed database.
- Linux displays: EDID data split across several `xrandr` lines is read correctly, and `edid-decode` product strings are preferred.
- macOS security posture: bootstrap token, secure token and Touch ID status are parsed from the real command output, and duplicate EDR products are removed.
- Linux security posture: pending updates are read from `apt-check`'s stderr, and the newest ClamAV scan is reported.
- Linux GPUs: total VRAM is read from `rocm-smi` by column name rather than position.
- Updater: a downloaded binary that fails its checksum is deleted instead of being left on disk.
- Updater: after a failed copy the backup file is closed before it is removed, so the removal succeeds on Windows.
- Windows lock file: the running-process check opens the process with `SYNCHRONIZE` access, so a live agent (exit code 259) is detected.

### Security

- The Trigger Release workflow passes its inputs through environment variables instead of interpolating them into the shell script, and rejects versions that aren't `vX.Y.Z`.

## [v3.3.0] - 2026-10-08

### Added

- `internal/supabase`, a single in-house client for all Supabase RPC, Storage, auth and Edge Function calls, with typed errors.
- Go fuzz targets for the audit-log parsers, checkpoint handling, updater version comparison and signature checks, Linux EDID decoding, extension metadata and per-OS command-output parsers, plus `make fuzz` and a nightly fuzzing workflow.
- License compliance tooling: an allow-list check in CI, a `THIRD_PARTY_NOTICES.txt` file and a CycloneDX SBOM for each release binary.
- Build provenance attestations for the release binaries and installers.
- OpenSSF Scorecard workflow and badge.
- `SECURITY.md`, a contributing guide and issue templates.

### Changed

- All Supabase access goes through `internal/supabase`; the `supabase-go` and `postgrest-go` SDKs are no longer used.
- Authentication errors are classified by HTTP status rather than by matching error strings.
- The updater checks for releases through a Supabase RPC that reports its status and retries once after re-authenticating.
- Update-check jitter uses cryptographic randomness.
- Link speed (`linkSpeedMbps`) is only collected on macOS and Windows, where it is available.
- Reduced complexity and duplication across the per-OS collectors.

### Removed

- The legacy `AutoUpdateChecker`; the updater now follows the Supabase release flow only.

### Fixed

- Token refresh sends the anon API key, so sessions renew instead of expiring.
- Payloads that receive HTTP 408 or 429 are retried instead of dropped.
- Three crashes in command-output parsers found by fuzzing; malformed values are now rejected.
- Placeholder locale names in browser extension metadata are resolved.

### Security

- Installers verify the downloaded binary against `SHA256SUMS` and refuse to install if the checksum file is missing.
- The installers are signed, checksummed and attested like the binaries.
- External commands are run by absolute path, closing a `PATH`-hijacking risk in 21 files.
- Scripts downloaded from Storage are rejected if they exceed the size limit.
- GitHub Actions are pinned to full commit SHAs and workflow tokens use least-privilege permissions.
- Binaries and runtime databases that had been committed by mistake were removed from the repository.

## [v3.2.8] - 2026-09-23

### Changed

- Updated Go and CI dependencies.

### Security

- The Supabase URL must use HTTPS.
- The install directory and agent binary get restrictive permissions.

## [v3.2.7] - 2026-07-20

### Changed

- Browser extensions report their extension ID as `Name` and the human-readable label as `DisplayName`.

## [v3.2.6] - 2026-06-17

### Added

- Software catalog, and software collection for every user account on the machine.

## [v3.2.5] - 2026-06-17

### Added

- `-debug-dump` flag that prints every collector's output as JSON.

### Security

- Sensitive values are no longer written to logs in clear text.

## [v3.2.4] - 2026-06-16

### Added

- Host security posture assessment for Windows, macOS and Linux, including patch and update compliance.

### Changed

- Payloads are sent through an enqueue RPC with retries and de-duplication.

### Fixed

- Parsing of security posture command output.

## [v3.2.3] - 2026-06-16

### Added

- Collection of operating-system services, with CLI support, a sync RPC and task handlers.

## [v3.2.2] - 2026-06-16

### Fixed

- An app is only reported as uninstalled after it is missing from 2 consecutive scans.
- Software collection commands run with timeouts.

## [v3.2.1] - 2026-06-16

### Added

- Emergency log: rare fatal failures (such as rejected credentials or tokens that can't be saved) are written to daily files kept for 3 days.
- A scheduled task that fails 3 times in a row raises one alert, and its recovery is logged.

### Changed

- Authentication recovery was reworked and is shared by logging and the scheduler.
- Software reconciliation only removes entries from sources that were actually scanned.

## [v3.2.0] - 2026-06-15

### Changed

- The updater checks for releases through a Supabase RPC and downloads binaries from Supabase Storage.

## [v3.1.3] - 2026-06-15

### Added

- Task handlers to enable and disable the firewall.
- Better peripheral detection and last-opened times for installed software.

## [v3.1.2] - 2026-06-14

### Added

- Double-click installers (`install.command`, `install.bat`, `sentinelgo-install.desktop`) included in releases.

### Fixed

- Errors from closing files and writing output are no longer ignored.

## [v3.1.1] - 2026-06-14

### Changed

- Printer detection parsing moved into separate, tested helpers.

## [v3.1.0] - 2026-06-13

### Added

- Per-task timeouts (`timeout_minutes` in the task payload) enforced by a watchdog that cancels overdue tasks.
- `reboot-device` task handler. Planned restarts are recorded so the triggering task is reported as successful rather than interrupted.

## [v3.0.3] - 2026-06-12

### Fixed

- macOS hardware and software inventory fixes.

## [v3.0.2] - 2026-06-12

### Added

- Native task handler framework with the first set of handlers.

## [v3.0.1] - 2026-06-11

### Added

- USB mass-storage device detection.

### Changed

- macOS service installation reworked.

## [v3.0.0] - 2026-06-11

### Fixed

- Audit-log checkpoint parsing, config handling and startup ordering.
- Hardware collection has a timeout, so a hung query can't stall agent-info updates.
- Tasks are marked as executing before they run, and tasks interrupted by a restart are marked failed instead of being run again.

### Security

- Release binaries are signed with Ed25519. The updater verifies the SHA-256 checksum and the signature before installing an update, and refuses updates with a missing or invalid signature.

## [v2.2.1] - 2026-06-11

### Changed

- Audit-log collectors reworked and improved.

## [v2.2.0] - 2026-06-10

### Added

- Network adapters report their device name.

### Changed

- Upgraded to gopsutil v4.
- Service lifecycle code moved into the service package.

### Fixed

- Windows software collection has timeouts, so a hung query can't stall the agent.

## [v2.1.18] - 2026-06-09

### Added

- More network details, extended Windows OS information and the timezone offset.
- More complete macOS system information.

## [v2.1.17] - 2026-06-09

### Added

- First release recorded in this repository: the cross-platform agent that reports system metrics to Supabase as a heartbeat and runs as a Windows Service, systemd unit or launchd daemon.

[Unreleased]: https://github.com/BrainStation-23/SentinelGo/compare/v6.1.0...HEAD
[v6.1.0]: https://github.com/BrainStation-23/SentinelGo/compare/v6.0.3...v6.1.0
[v6.0.3]: https://github.com/BrainStation-23/SentinelGo/compare/v6.0.2...v6.0.3
[v6.0.2]: https://github.com/BrainStation-23/SentinelGo/compare/v6.0.1...v6.0.2
[v6.0.1]: https://github.com/BrainStation-23/SentinelGo/compare/v6.0.0...v6.0.1
[v6.0.0]: https://github.com/BrainStation-23/SentinelGo/compare/v5.1.2...v6.0.0
[v5.1.2]: https://github.com/BrainStation-23/SentinelGo/compare/v5.1.1...v5.1.2
[v5.1.1]: https://github.com/BrainStation-23/SentinelGo/compare/v5.1.0...v5.1.1
[v5.1.0]: https://github.com/BrainStation-23/SentinelGo/compare/v5.0.1...v5.1.0
[v5.0.1]: https://github.com/BrainStation-23/SentinelGo/compare/v5.0.0...v5.0.1
[v5.0.0]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.13...v5.0.0
[v4.0.13]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.12...v4.0.13
[v4.0.12]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.11...v4.0.12
[v4.0.11]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.10...v4.0.11
[v4.0.10]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.9...v4.0.10
[v4.0.9]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.8...v4.0.9
[v4.0.8]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.7...v4.0.8
[v4.0.7]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.6...v4.0.7
[v4.0.6]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.5...v4.0.6
[v4.0.5]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.4...v4.0.5
[v4.0.4]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.3...v4.0.4
[v4.0.3]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.2...v4.0.3
[v4.0.2]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.1...v4.0.2
[v4.0.1]: https://github.com/BrainStation-23/SentinelGo/compare/v4.0.0...v4.0.1
[v4.0.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.7.2...v4.0.0
[v3.7.2]: https://github.com/BrainStation-23/SentinelGo/compare/v3.7.1...v3.7.2
[v3.7.1]: https://github.com/BrainStation-23/SentinelGo/compare/v3.7.0...v3.7.1
[v3.7.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.6.1...v3.7.0
[v3.6.1]: https://github.com/BrainStation-23/SentinelGo/compare/v3.6.0...v3.6.1
[v3.6.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.5.1...v3.6.0
[v3.5.1]: https://github.com/BrainStation-23/SentinelGo/compare/v3.5.0...v3.5.1
[v3.5.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.4.0...v3.5.0
[v3.4.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.3.0...v3.4.0
[v3.3.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.8...v3.3.0
[v3.2.8]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.7...v3.2.8
[v3.2.7]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.6...v3.2.7
[v3.2.6]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.5...v3.2.6
[v3.2.5]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.4...v3.2.5
[v3.2.4]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.3...v3.2.4
[v3.2.3]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.2...v3.2.3
[v3.2.2]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.1...v3.2.2
[v3.2.1]: https://github.com/BrainStation-23/SentinelGo/compare/v3.2.0...v3.2.1
[v3.2.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.1.3...v3.2.0
[v3.1.3]: https://github.com/BrainStation-23/SentinelGo/compare/v3.1.2...v3.1.3
[v3.1.2]: https://github.com/BrainStation-23/SentinelGo/compare/v3.1.1...v3.1.2
[v3.1.1]: https://github.com/BrainStation-23/SentinelGo/compare/v3.1.0...v3.1.1
[v3.1.0]: https://github.com/BrainStation-23/SentinelGo/compare/v3.0.3...v3.1.0
[v3.0.3]: https://github.com/BrainStation-23/SentinelGo/compare/v3.0.2...v3.0.3
[v3.0.2]: https://github.com/BrainStation-23/SentinelGo/compare/v3.0.1...v3.0.2
[v3.0.1]: https://github.com/BrainStation-23/SentinelGo/compare/v3.0.0...v3.0.1
[v3.0.0]: https://github.com/BrainStation-23/SentinelGo/compare/v2.2.1...v3.0.0
[v2.2.1]: https://github.com/BrainStation-23/SentinelGo/compare/v2.2.0...v2.2.1
[v2.2.0]: https://github.com/BrainStation-23/SentinelGo/compare/v2.1.18...v2.2.0
[v2.1.18]: https://github.com/BrainStation-23/SentinelGo/compare/v2.1.17...v2.1.18
[v2.1.17]: https://github.com/BrainStation-23/SentinelGo/releases/tag/v2.1.17
