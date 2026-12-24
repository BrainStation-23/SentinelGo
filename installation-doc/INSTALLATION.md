# SentinelGo Installation Guide

## Overview
SentinelGo is a cross-platform monitoring agent that runs as a system service. This guide provides multiple installation methods for Linux, macOS, and Windows.

## Quick Start

### Choose Your Platform:
- **[Linux](#linux)** - Ubuntu, Debian, CentOS, RHEL, etc.
- **[macOS](#macos)** - Intel and Apple Silicon
- **[Windows](#windows)** - Windows 10/11

### Installation Methods:
1. **Automated Scripts** - Recommended for most users
2. **Manual Installation** - For advanced users and custom setups

## 🔐 Verify Your Download (Recommended)

The installers run as root or Administrator, so check them before you run them. Every release asset — the binaries and the installers (`install.sh`, `install.command`, `install.bat`, `sentinelgo-install.desktop`) — is listed in `SHA256SUMS`, signed with the SentinelGo release key (`<file>.sig`), and has a GitHub build-provenance attestation.

**Checksums** (run in the folder holding the downloaded files):

```bash
# Linux
sha256sum -c SHA256SUMS --ignore-missing

# macOS
shasum -a 256 -c SHA256SUMS --ignore-missing
```

```powershell
# Windows: compare the output with the matching line in SHA256SUMS
Get-FileHash .\install.bat -Algorithm SHA256
Get-FileHash .\sentinelgo-windows-amd64.exe -Algorithm SHA256
```

**Provenance** (proves the file was built by this repository's release workflow; needs the [GitHub CLI](https://cli.github.com/)):

```bash
gh attestation verify SHA256SUMS --repo BrainStation-23/SentinelGo   # authenticates the checksum list
gh attestation verify install.sh --repo BrainStation-23/SentinelGo
gh attestation verify sentinelgo-linux-amd64 --repo BrainStation-23/SentinelGo
```

If a check fails, do not run the file. Download it again from the official release page.

The installers also check the binary themselves. `install.sh` and `install.bat` verify the SentinelGo binary against `SHA256SUMS` before installing it, and abort on a mismatch or on a binary that is not a published release asset. Keep `SHA256SUMS` in the same folder as the installer: without it the install stops. `install.sh` also picks the binary that matches your OS and CPU (for example `sentinelgo-darwin-arm64` on Apple Silicon), so a full release download installs the right file.

## 🚀 Quick Installation (One Command)

After downloading (and verifying) the release from GitHub, simply run:

```bash
# For Linux/macOS
sudo ./install.sh

# For Windows (run as Administrator)
./install.bat

```

That's it! SentinelGo will be installed and configured to start automatically on system boot.

### 📝 Configuration Handling

All installation scripts support automatic configuration handling:

- **If enrollment.json exists** in the same directory as the installation script, the script hands it to the agent (`sentinelgo enroll -from-file`) and then deletes it (#639).
  - It holds a single-use enrollment token in the same format as the agent's own `enrollment.json`: `enrollment_token`, plus either `server_url` and `anon_key` or `console_url`.
  - The agent saves the token sealed and enrolls when its service starts. The token never appears on a command line or on screen.
- **If config.json exists** in the same directory, it is installed to the data folder, readable only by root or administrators. The copy in the current directory is kept.
  - It replaces a `config.json` the agent hasn't imported yet, also on a reinstall. Each console download rotates the agent's secret, so the newest file must win (#639).
  - On Windows, while an older install's `C:\SentinelGo\.sentinelgo\config.json` still exists, the new file goes there, because the agent imports from that folder first.
- **The agent imports it once.** On its next start it merges `config.json` into its own state file, `agent.state`, which the OS encrypts (DPAPI on Windows, `systemd-creds` on Linux, a key in the System keychain on macOS). `systemd-creds` needs systemd 250 or later; on older Linux systems (Ubuntu 22.04, Debian 11, RHEL 8, Amazon Linux 2) `agent.state` is not encrypted, only readable by root.
  - The fields in the file win; the device's identity and its other settings stay.
  - Once the agent has signed in and reported, it deletes the imported `config.json`, so the backend key and credentials don't stay on disk in plain text (#636).
  - Running the same file again changes nothing.
- **With neither file**, the agent starts unconfigured and waits to be enrolled: `sentinelgo enroll -token - -console <console address>` with the token on stdin, or a code from the console.

#### Data folder by platform:
- **Linux**: `/opt/sentinelgo/.sentinelgo/`
- **macOS**: `/opt/sentinelgo/.sentinelgo/`
- **Windows**: `C:\Program Files\SentinelGo\.sentinelgo\` (older versions used `C:\SentinelGo\.sentinelgo\`; the agent moves what it needs and removes the old folder after a successful start)

To change a setting later, put a `config.json` holding just that setting in the data folder (as an administrator or root) and restart the service; it is imported the same way.

---


## 🖱️ Clickable Install (Double-Click)

Prefer not to use a terminal? Each download includes a clickable installer next to `install.sh`. Double-clicking runs the same `install.sh`, so the `config.json` bundled with your download is picked up automatically.

### macOS — `install.command`
1. Unzip the download.
2. Double-click **`install.command`** — a Terminal window opens and runs the installer.
3. If macOS warns *"install.command cannot be opened because it is from an unidentified developer"*, **right-click (Control-click) the file → Open → Open** once to allow it.
4. Enter your password when prompted (installation needs administrator rights).

### Linux — `sentinelgo-install.desktop`
1. Unzip the download.
2. Right-click **`sentinelgo-install.desktop`** → **Allow Launching** (GNOME) or mark it trusted (your desktop's equivalent). Downloaded launchers stay blocked until trusted.
3. Double-click it — a terminal opens and runs the installer; enter your password when prompted.

> Desktop environments differ in how they handle `.desktop` launchers. If double-clicking does nothing, use the reliable terminal fallback:
> ```bash
> chmod +x install.sh && sudo ./install.sh
> ```

Windows users: keep using **`install.bat`** (double-click; it auto-elevates via UAC).

---


## 🛠️ Installation Commands

The `install.sh` script supports multiple commands:

### Install (Default)
```bash
sudo ./install.sh install
```
- Installs SentinelGo as a system service
- Creates necessary directories and permissions
- Sets up auto-start on boot
- Starts the service immediately

### Read-only build
```bash
sudo ./install.sh install --readonly
```
```bat
install.bat install --readonly
```
- Installs `sentinelgo-readonly-<os>-<arch>` instead of the full binary
- Without `--readonly`, a folder with only the read-only binary (the console's read-only download) installs it too, so a double-click works; with both binaries present the full one is installed
- The read-only agent reports inventory but runs no scripts or device commands, and DLP only monitors
- The console can switch a device between the two builds later; the agent follows on its next update check

### Devices without an interactive owner
```bash
sudo ./install.sh install --custodian
```
```bat
install.bat install --custodian
```
- Commands a person starts in the console need the device side's approval. By default (`owner` mode) the device's owner approves on the device. On a device with no interactive owner, such as a server, `--custodian` lets its custodian approve in the portal instead.
- The mode is pinned on the device; the console can't change it. To change it later, as root or Administrator: `sentinelgo -consent-mode custodian` (or `owner`). Without `--custodian` a reinstall keeps the device's mode.

### Update
```bash
sudo ./install.sh update
```
- Updates the binary while keeping configuration
- Restarts the service with new version

### Status Check
```bash
sudo ./install.sh status
```
- Shows current service status
- Displays log locations

### Uninstall
```bash
sudo ./install.sh uninstall
```
- Removes the service
- Optionally removes all data and user

### Help
```bash
./install.sh help
```
- Shows all available commands

---

## 🖥️ Platform-Specific Details

### Ubuntu/Debian/CentOS
- Uses **systemd** for service management
- Binary location: `/opt/sentinelgo/sentinelgo`
- Config location: `/opt/sentinelgo/.sentinelgo/`
- Service name: `sentinelgo`
- Runs as **root** user for full system access

#### Service Management:
```bash
sudo systemctl start sentinelgo      # Start
sudo systemctl stop sentinelgo       # Stop
sudo systemctl restart sentinelgo    # Restart
sudo systemctl status sentinelgo     # Status
sudo systemctl enable sentinelgo     # Enable on boot
sudo systemctl disable sentinelgo    # Disable on boot
journalctl -u sentinelgo -f         # View logs
```

### macOS
- Uses **launchd** for service management
- Binary location: `/opt/sentinelgo/sentinelgo`, or `/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo` once the full agent is installed as an app bundle (#693). The bundle is what lets the agent hold the Endpoint Security entitlement; installing it removes the old binary, and auto-update keeps the bundle intact. The read-only build stays a plain binary.
- Config location: `/opt/sentinelgo/.sentinelgo/`
- Service name: `com.sentinelgo.agent`
- Runs as **current user** for better compatibility

#### Service Management:
```bash
sudo launchctl load /Library/LaunchDaemons/com.sentinelgo.agent.plist    # Load
sudo launchctl unload /Library/LaunchDaemons/com.sentinelgo.agent.plist  # Unload
sudo launchctl start com.sentinelgo.agent                               # Start
sudo launchctl stop com.sentinelgo.agent                                # Stop
launchctl list | grep sentinelgo                                        # Status
tail -f /var/log/sentinelgo.log                                         # Logs
tail -f /var/log/sentinelgo.error.log                                   # Error logs
```

#### macOS Script Commands:
```bash
install-macos.sh install        # Install service
install-macos.sh uninstall      # Remove service
install-macos.sh help           # Show help
```

#### macOS Security Alert:
If you see "sentinelgo was blocked because it is not from an identified developer":
1. Open **System Settings → Privacy & Security**
2. Scroll down and click **"Allow Anyway"** next to sentinelgo
3. Run the installation script again

## 🐧 Linux

### Prerequisites
- Linux (systemd-based distro: Ubuntu 18.04+, Debian 10+, CentOS 8+, RHEL 8+, etc.)
- `sudo` or root access

### Option 1: Package with an enrollment token (Recommended)
One `.deb` or `.rpm` serves every device: no per-device `config.json`. Each device enrolls on first start with a token from the console and gets its own identity. Download the package for your CPU from GitHub Releases, check it against `SHA256SUMS`, and install it with the token in the environment:

```bash
# Read the token without echoing it, so it stays out of the shell history
# and off sudo's command line (which `ps` shows to every user).
read -rs -p 'Enrollment token: ' SENTINELGO_ENROLLMENT_TOKEN && echo
export SENTINELGO_ENROLLMENT_TOKEN SENTINELGO_CONSOLE_URL=https://<console>

# Debian / Ubuntu
sudo --preserve-env=SENTINELGO_ENROLLMENT_TOKEN,SENTINELGO_CONSOLE_URL \
  apt install ./sentinelgo-linux-amd64.deb

# RHEL / Fedora / Rocky / Alma
sudo --preserve-env=SENTINELGO_ENROLLMENT_TOKEN,SENTINELGO_CONSOLE_URL \
  dnf install ./sentinelgo-linux-amd64.rpm

unset SENTINELGO_ENROLLMENT_TOKEN
```

`sudo SENTINELGO_ENROLLMENT_TOKEN=<token> apt install …` works too, but it puts the token in the shell history and on sudo's command line for as long as the install runs.

- Packages: `sentinelgo-linux-{amd64,arm64}.{deb,rpm}`, and `sentinelgo-readonly-linux-…` for the read-only build. Installing one build replaces the other (on RPM systems use `dnf swap`).
- The package installs `/opt/sentinelgo/sentinelgo`, saves the token next to the config (readable by root only), and installs and starts the `sentinelgo` systemd service. The agent asks the console for its API address (`https://<console>/.well-known/sentinelgo-enroll`) and exchanges the token for its own credentials. Instead of the console, `SENTINELGO_SERVER_URL` and `SENTINELGO_ANON_KEY` name the API directly.
- **Ansible, cloud-init, Landscape and other configuration management:** install the package without a token and write `/etc/sentinelgo/enrollment.json`, owned by root with mode `0600`, before or after the package:

  ```json
  {"enrollment_token": "<token>", "console_url": "https://<console>"}
  ```

  (or `server_url` and `anon_key` instead of `console_url`). The agent waits for the file and enrolls on its next attempt, within about 16 minutes. It ignores a file that anyone but root can read or write. It never changes or deletes the file; remove it once the device has enrolled. A token from the installer's environment wins over the file. Every device that gets the same file uses the same token, so use one the console accepts on that many devices.
- Each device enrolls with its DMI serial, SMBIOS UUID and an ID derived from `/etc/machine-id`, so that the backend can tell devices apart. The machine ID itself is never sent: the agent sends `systemd-id128 machine-id --app-specific=7839686e92a6406694c7f67423bc2530`. Before cloning a VM image, empty `/etc/machine-id` (`truncate -s0 /etc/machine-id`), so each clone gets its own ID.
- In a container or chroot without systemd, the package installs only the binary; start the agent later with `sudo /opt/sentinelgo/sentinelgo -install`.
- Upgrade by installing a newer package; the agent keeps its identity. The agent also updates itself, so `dpkg -V` / `rpm -V` can report the binary as changed. `apt remove` / `dnf remove` removes the service and keeps `/opt/sentinelgo/.sentinelgo` (the agent's identity) for a reinstall. With uninstall protection on, the removal needs the device's uninstall token, as the MSI does: `sudo SENTINELGO_UNINSTALL_TOKEN=<token> apt remove sentinelgo` (or `dnf remove`); without it the package stays and the agent keeps running; `apt purge` deletes it too, and `/etc/sentinelgo` with its token file. On RPM systems, delete both directories by hand.
- Token enrollment of Linux devices needs a backend that accepts them (Compliance-OS#1391). An older backend refuses the token; the agent logs the refusal once and waits. Restart the service once the backend is updated.

### Option 2: Using Installation Script
```bash
# Download Linux binary from GitHub Releases
# https://github.com/BrainStation-23/SentinelGo/releases/latest

# Run as root
sudo ./install.sh install
```

### Option 3: Manual Installation

#### 1. Download the Binary
Download the latest Linux binary from GitHub Releases:
```
https://github.com/BrainStation-23/SentinelGo/releases/latest
```
Choose file named `sentinelgo-linux-amd64` (or `-arm64` for ARM).

#### 2. Create Directory and Copy Binary
```bash
sudo mkdir -p /opt/sentinelgo
sudo cp sentinelgo-linux-amd64 /opt/sentinelgo/sentinelgo
sudo chmod +x /opt/sentinelgo/sentinelgo
```

#### 3. Create Configuration
```bash
sudo install -d -m 700 /opt/sentinelgo/.sentinelgo
# Optional: a per-agent config.json, if you have one. The agent imports it
# once into its encrypted agent.state and then deletes it.
# sudo install -m 600 ./config.json /opt/sentinelgo/.sentinelgo/config.json

# Without one, enroll with a token from the console (token on stdin):
# read -rs TOKEN && printf '%s\n' "$TOKEN" | sudo /opt/sentinelgo/sentinelgo enroll -token - -console <console address>
```

#### 4. Create systemd Service
```bash
sudo tee /etc/systemd/system/sentinelgo.service > /dev/null <<'EOF'
[Unit]
Description=SentinelGo Agent
After=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/opt/sentinelgo
ExecStart=/opt/sentinelgo/sentinelgo -run -config .sentinelgo/config.json
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=sentinelgo
Environment=HOME=/opt/sentinelgo
Environment=XDG_CONFIG_HOME=/opt/sentinelgo/.sentinelgo

[Install]
WantedBy=multi-user.target
EOF
```

#### 5. Enable and Start Service
```bash
sudo systemctl daemon-reload
sudo systemctl enable sentinelgo
sudo systemctl start sentinelgo
```

#### 6. Verify Installation
```bash
sudo systemctl status sentinelgo
```
Should show `active (running)`.


### Service Management:
```bash
sudo systemctl start sentinelgo         # Start
sudo systemctl stop sentinelgo          # Stop
sudo systemctl restart sentinelgo       # Restart
sudo systemctl status sentinelgo        # Status
sudo systemctl enable sentinelgo        # Enable on boot
sudo systemctl disable sentinelgo       # Disable on boot
sudo journalctl -u sentinelgo -f       # View logs
```

### Uninstall (if needed)
```bash
sudo systemctl stop sentinelgo
sudo systemctl disable sentinelgo
sudo rm -f /etc/systemd/system/sentinelgo.service
sudo systemctl daemon-reload
sudo rm -rf /opt/sentinelgo
```

### Troubleshooting

#### Service Not Starting
```bash
# Check service status
sudo systemctl status sentinelgo

# Check for errors
sudo journalctl -u sentinelgo -n 20

# Check binary permissions
ls -la /opt/sentinelgo/sentinelgo
```

#### Permission Issues
```bash
# Fix ownership (runs as root)
sudo chown -R root:root /opt/sentinelgo

# Fix permissions
sudo chmod +x /opt/sentinelgo/sentinelgo
```

#### Clipboard DLP Shows "Not supported"
Clipboard DLP needs no extra packages on X11 sessions or on Wayland desktops that run XWayland (GNOME, KDE Plasma, Sway and other wlroots compositors do by default). The agent reads the clipboard over X11 itself. The console's clipboard status says why it can't run:

| Status | Meaning | Fix |
|---|---|---|
| `x11_unavailable` | `DISPLAY` is set but the X server (or XWayland) can't be reached | Check that XWayland isn't disabled for the session |
| `wayland_no_data_control` | Wayland without XWayland, and the compositor has no data-control protocol (GNOME with XWayland turned off) | Re-enable XWayland. There's no supported way to watch the clipboard otherwise |
| `no_wl_clipboard` | Wayland without XWayland, on a compositor with data-control (KDE, wlroots) | `sudo apt install wl-clipboard` (or `dnf`/`zypper`) |
| `no_xclip_or_xsel` | The X server lacks the XFixes extension (rare) | `sudo apt install xclip` |
| `no_graphical_session` | No desktop session (a server, or SSH only) | Nothing to fix: there's no clipboard to watch |

Don't install `wl-clipboard` on GNOME to fix a status: GNOME has no data-control protocol, and the agent never uses it there. The helper checks again every minute, so the status updates without a restart. Its log is `~/.cache/SentinelGo/dlp-session.log`, and the line `DLP helper: clipboard via ...` names the method in use.

### Windows

#### Option 1: Using Installation Script (Recommended)
```cmd
# Download the Windows binary from GitHub Releases
# https://github.com/BrainStation-23/SentinelGo/releases/latest

# Run as Administrator
install.bat install
```

#### Windows Script Commands:
```cmd
install.bat install        # Install service
install.bat uninstall      # Remove service
install.bat update         # Update binary
install.bat status          # Show service status
install.bat help            # Show help
```


#### Option 2: Manual Windows Installation
```cmd
# Run as Administrator
# 1. Create the program folder
mkdir "C:\Program Files\SentinelGo"

# 2. Copy binary (choose your architecture)
copy sentinelgo-windows-amd64.exe "C:\Program Files\SentinelGo\sentinelgo.exe"

# 3. Enroll with a token from the console: type or paste it on stdin, so it isn't
#    in the process list or your history. This saves it encrypted (enrollment.json
#    in the data folder); the service exchanges it for the agent's credentials
#    and saves those in the encrypted agent.state.
"C:\Program Files\SentinelGo\sentinelgo.exe" enroll -token - -console <console address>

# 4. Install as service
sc.exe create sentinelgo binPath= "\"C:\Program Files\SentinelGo\sentinelgo.exe\" -run" start= auto
sc.exe description sentinelgo "SentinelGo Agent - Cross-platform monitoring service"
sc.exe start sentinelgo
```

**Windows Service Management:**
- Uses **Windows Service** for service management
- Binary location: `C:\Program Files\SentinelGo\sentinelgo.exe`
- Data folder: `C:\Program Files\SentinelGo\.sentinelgo\` (readable only by SYSTEM and Administrators)
- Service name: `sentinelgo`

#### Service Management (Run as Administrator):
```cmd
sc.exe start sentinelgo          # Start
sc.exe stop sentinelgo           # Stop
sc.exe query sentinelgo          # Status
sc.exe delete sentinelgo         # Delete service
```

#### Windows Script Commands:
```cmd
install.bat install        # Install service
install.bat uninstall      # Remove service
install.bat update         # Update binary
install.bat status         # Show status
install.bat help           # Show help
```

#### Option 3: MSI for MDM and silent installs
`sentinelgo-windows-amd64.msi` is one package for every device. An MDM (or any software deployment tool) installs it silently, as SYSTEM, with the device's single-use enrollment token from the console:

```cmd
msiexec /i sentinelgo-windows-amd64.msi /qn SERVER_URL=https://<project>.supabase.co ANON_KEY=<anon key> ENROLLMENT_TOKEN=<token>
```

- The agent goes to `C:\Program Files\SentinelGo\sentinelgo.exe` and runs as the `SentinelGo` service. Its data folder is `C:\Program Files\SentinelGo\.sentinelgo`, readable only by SYSTEM and Administrators. Its state (`agent.state`: identity, credentials, backend) is encrypted with DPAPI for the machine, so a copy of the file is useless on another device (#636).
- Versions before #636 kept their data in `C:\SentinelGo\.sentinelgo`. The new version copies what it needs into the new folder on its first start, and deletes the old folder once it has signed in and reported (not while a self-update still waits for its health check, so a rollback still works).
- Standard users can't create files under `Program Files`. The agent still reads `config.json` and the saved token (`enrollment.json`) only if SYSTEM, the Administrators group or an administrator's account owns them and no one else can write them, and creates its own files that way. It moves a `config.json` that fails this check to `config.json.untrusted-<time>`, starts unconfigured, and records this in the emergency log in the data folder.
- Before the service first starts, the installer saves the token next to the config; the agent exchanges it for its own credentials and deletes it. The three properties are hidden from the installer log.
- Without the properties, an existing config is kept, and only a code from the package or the dialog (below) is saved; an upgrade saves nothing. A device installed without a token runs the service, which waits for one: from the policy key below, or a code. The emergency log in the data folder (`C:\Program Files\SentinelGo\.sentinelgo\emergency-<date>.log`) says what it is waiting for.
- A newer MSI upgrades in place and keeps the agent's identity. Installed apps shows no Uninstall button for SentinelGo, so it isn't removed casually. The MDM or an administrator removes it with `msiexec /x sentinelgo-windows-amd64.msi /qn` (or `msiexec /x {ProductCode} /qn`; the code is in `sentinelgo-installers.json`). That removes the service and the program and leaves the data folder `C:\Program Files\SentinelGo\.sentinelgo`.
- **Uninstall protection.** With uninstall protection switched on in the console (Settings → Agent), removing the agent needs the device's uninstall token, shown on the device's Management tab: `msiexec /x {ProductCode} /qn UNINSTALL_TOKEN=XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`, or for a script install `sentinelgo.exe -uninstall -uninstall-token -` with the token on stdin. Case, dashes and spaces don't matter. Without the right token the uninstall fails (1603 for the MSI) and the service keeps running. The agent syncs the token's hash every 15 minutes, so a rotated token stops working after the next sync; until a device's first sync, it lets the uninstall through. Installing a newer MSI over it never needs the token. This is a deterrent, not tamper protection: an administrator can still stop and delete the service by hand (`sc stop`, `sc delete`).
- On a device without an interactive owner (a server, a kiosk), add `CONSENT_MODE=custodian`: its custodian approves commands in the portal instead of an owner on the device. Without it the device keeps its mode (`owner` on a new install).
- It doesn't install over an agent installed by `install.bat` or a per-agent package: uninstall that first.
- The MSI isn't Authenticode-signed yet, so SmartScreen warns when it is opened by hand. Check it against `SHA256SUMS` (it has a `.sig` like every asset). `sentinelgo-installers.json` lists the MSI's ProductCode and SHA-256 for deployment tools.
- **Intune or Group Policy instead of properties.** Set the token in the policy registry key `HKLM\SOFTWARE\Policies\SentinelGo`: `EnrollmentToken`, plus either `ConsoleURL` (the console's https address; the agent reads the API from it) or `ServerURL` and `AnonKey`. The policy can arrive before or after the MSI: the agent waits for it and enrolls on its next attempt (within about 16 minutes: retries are at most 15 minutes apart, plus up to a minute for an attempt already under way). `installer/admx/SentinelGo.admx` with `en-US/SentinelGo.adml` sets it: copy them to `PolicyDefinitions` for GPO, or import them in Intune (Devices → Configuration → Import ADMX). Every targeted device gets the same value, so use a token the console accepts on that many devices, and give it a short expiry. Windows lets every local user read `HKLM\SOFTWARE\Policies`, so until the agent is installed, anyone signed in to a targeted PC can copy the token and enroll devices of their own with it. Once installed, the agent restricts the key to SYSTEM and administrators, but a policy refresh that recreates the key opens it again. Let the token expire, or revoke it, when the rollout is done. MSI properties win over the policy key; it wins over a code from the package or the dialog below.
- **Double-click without a code.** A full-UI install with no `ENROLLMENT_TOKEN` and no policy key asks for an enrollment code: paste `https://<console>#<code>` from the console, or type the code and the console's address. Leave both blank to skip (the agent then waits for a policy key). Silent installs and upgrades never ask, and nor does a reinstall over a config left by an earlier install (the agent keeps its enrollment). A file named like a console download (below) doesn't ask either: it shows its file name, which holds the console's address, and asks you to confirm before installing. From the command line, `sentinelgo enroll -code https://<console>#<code>` saves a code the same way.
- `sentinelgo-readonly-windows-amd64.msi` is the same package with the read-only agent, for deploying read-only devices with Intune, GPO or another tool. It takes the same properties, with a read-only deployment token from the console (Settings → Enrollment). It has its own ProductCode (in `sentinelgo-installers.json`, under `flavors.readonly`), and installing either MSI replaces the other. `sentinelgo-readonly-darwin-universal.pkg` is the read-only macOS package.

#### Self-service downloads (MSI and pkg)
A person who downloads the agent from the console and double-clicks it can't pass MSI properties or a managed-preferences profile. Instead, the console personalises the same package for each download without changing a byte of it:

- **MSI:** the file is named `SentinelGo-<console host>_<code>.msi`. The MSI isn't Authenticode-signed yet (above), so for now the file name is how a download carries its code. Once it is signed (#358), a tag in its signature will carry the console's address and a single-use code as well. The signature doesn't cover the tag, so the package still verifies (`Get-AuthenticodeSignature`), and the agent reads the tag first.
- **pkg:** the file is named `SentinelGo-<console host>_<code>.pkg`. A pkg has no tag.

A copy suffix that a browser adds to the file name, such as ` (1)`, is fine. Any other renaming loses the file-name code, including a change to the case of `SentinelGo-`; a double-clicked MSI then asks for one (above), and leaving that blank still uses a tag.

At install time, `sentinelgo enroll -from-installer <package>` reads the code and the console from the tag, then from the file name, and saves them next to the config. On first start the agent asks that console for its API address and key (`https://<console>/.well-known/sentinelgo-enroll`), then exchanges the code for its credentials. The console and the API must both be `https`. If the console can't be reached yet, the agent keeps retrying.

- **Precedence.** MSI properties (or a Linux package's environment) come first, then macOS managed preferences, the Windows policy key or the Linux `/etc/sentinelgo/enrollment.json`, then a code typed into the MSI, then the tag, then the file name. An MSI installed with `ENROLLMENT_TOKEN` never reads its tag.
- **Server identity.** The tag and the file name aren't covered by the signature, so they don't vouch for the server. No source changes the server of an agent that already has a config: MSI properties, managed preferences, the policy key and the Linux admin file are read only until the agent first enrolls, and a tag or file name never is afterwards. After enrolling, the agent's state records where the token came from (`enrolled_via`: `properties`, `managed_prefs`, `policy`, `admin_file`, `code_entry`, `tag` or `file_name`) and the console (`console_url`). The agent also writes the server and console to the system log (on Windows, the Application event log, source `SentinelGo`), and every command approval prompt names the console that asks.
- **Only consoles verified by a broker (#632).** The tag, the file name and a typed code aren't covered by the signature, so on their own anyone could rename our genuine installer to point a device at a console they run. The agent therefore enrolls through them only with a console a broker has verified. The broker (our main Compliance-OS server, for official builds) approves our clients' consoles and signs a short-lived attestation for each. The console serves it in its discovery document, and the agent checks it against the broker root keys compiled into the build. The attestation names the console's exact address, so it can't be reused anywhere else. A console without one gets no self-service enrollments: the agent logs why (`emergency-<date>.log` next to the config) and keeps retrying, so a console approved later still works. The state records the verified organization (`console_org`), and the system log shows it.
  - Admin channels (MSI properties, the policy key, managed preferences, a Linux package's environment or `/etc/sentinelgo/enrollment.json`) never need a broker: the device's administrator chose the server.
  - A build from source trusts no broker, so it does no self-service enrollment. To run your own broker, set it up on your Compliance-OS (see its `docs/sentinelgo-broker.md`) and build the agent with your root key: `go run ./scripts/broker roots -keys <your root public key> -out internal/enrollment/brokerroots.go`, then build. The same tool makes the keys (`gen-root`, `gen-intermediate`).
  - The agent checks the attestation only when it enrolls. If a console is later suspended, or the broker is unreachable, devices already enrolled are unaffected.
- **The signed-in user confirms (#631).** Before a tag, file name or typed code is used, the agent asks the signed-in user: *Connect this device to `<console host>`?*, naming the organization the broker verified. **Connect** enrolls. **Don't connect** deletes the code, and the agent stays installed but unenrolled (a new download or an admin channel can still enroll it). Don't connect is the default button, so pressing Return never connects. With no one signed in, or no answer within 10 minutes, the agent keeps the code and asks again later. Admin channels never ask. On a Mac or PC with several signed-in users, the first to answer decides.
- **Tag and file name must agree.** A double-clicked MSI shows its file name, with the console in it, before it installs. If the package's tag names a different console from its file name, the install fails instead of enrolling with a console the person wasn't shown. Download the installer again from the console.
- **Needs a backend that accepts the codes (Compliance-OS#1379).** An older backend accepts only the console's 64-character enrollment tokens and refuses any other code from a tag, a file name or the MSI's dialog; the agent logs the refusal and doesn't retry that code.

---

## 🔧 Troubleshooting

### Service Not Starting
1. Check permissions: Ensure running as root/administrator
2. Check logs: Use platform-specific log commands above
3. Verify binary: Ensure correct binary for your OS

### Permission Errors
- **Linux/macOS**: Always use `sudo`
- **Windows**: Right-click and "Run as Administrator"

### Binary Not Found
- Ensure the binary is in the same directory as the installation script
- Verify you downloaded the correct binary for your OS and architecture
- Check file permissions: binary should be executable

### Port Conflicts
- SentinelGo uses HTTPS (port 443) for backend communication
- Check if another service is blocking network access
- Verify firewall settings allow outbound connections

---

## 📁 File Locations After Installation

### Linux/macOS
```
/opt/sentinelgo/
├── sentinelgo              # Main binary
└── .sentinelgo/
    └── agent.state         # Encrypted state (identity, credentials, settings)
```

### Windows
```
C:\Program Files\SentinelGo\
├── sentinelgo.exe          # Main binary
└── .sentinelgo\
    └── agent.state         # Encrypted state (identity, credentials, settings)
```

A `config.json` in `.sentinelgo` is only there between an install (or an administrator's change) and the agent's next healthy start, which imports and deletes it.
## 🗑️ Complete Removal

To completely remove SentinelGo:

```bash
# Linux/macOS
sudo ./install.sh uninstall
# Answer 'y' when asked to remove all data

# Windows
./install.bat uninstall
# Run as Administrator
```

This removes:
- Service configuration
- Binary files
- Configuration files
- Service user account (Linux only)
- Log files
- Auto-start settings

---
