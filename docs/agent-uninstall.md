# Uninstall the agent from the console

An admin can remove the agent from a device in the console, and the agent
removes itself (#578). Backend side: Compliance-OS#1246; contract:
Compliance-OS#1247. Before this, every
way to remove the agent needed someone at the device, and with uninstall
protection on (#566, Compliance-OS `docs/agent-uninstall-token.md`) they also
had to type the device's token.

The agent never keeps the token. It holds only the salted hash
(`uninstall_protection.json`), so it fetches the token when it runs the task,
keeps it in memory and passes it only to `msiexec`.

Windows, macOS and Linux. Both builds (full and read-only): removing the agent
changes only the agent, like `agent-update`.

## Contract

The agent ↔ backend contract is
[Compliance-OS#1247](https://github.com/BrainStation-23/Compliance-OS/issues/1247)
(v1): the `agent-uninstall` command and capability `agent_uninstall_v1`
(§1), `agent_get_uninstall_grant` (§2), the task result (§3),
`agent_report_uninstall` (§4) and the timing (§5). The agent follows it; a
change starts there, with a new contract version.

## Agent behaviour

1. **Find the install.** Before anything else the agent works out the method
   (§3). On Windows it finds the MSI's ProductCode through the UpgradeCodes
   of both MSIs: the generic MSI (`{80615706-0C1E-43A0-8101-8F2B18A05C7B}`,
   `scripts/msi`) and the backend's per-agent MSI
   (`{C44C40C2-EA38-4EB0-AF7C-9B98F556B4AD}`, Compliance-OS
   `src/lib/installer-packages/msi.ts`). It asks `MsiEnumRelatedProductsW`
   first, and reads `HKLM\SOFTWARE\Classes\Installer\UpgradeCodes` if that
   fails. On Unix it needs root.
2. **Get the token** (§2). It is kept in memory only: never logged, never in
   `taskstore`, the note or the result.
3. **Check it.** The same check as `sentinelgo uninstall-check`
   (`uninstallprotect.Check`) against the synced hash. If it doesn't match,
   the agent syncs the protection state once (the token may have been
   rotated since the last sync) and checks again. A token that still doesn't
   match fails the task, so a half-uninstalled agent can't happen. With
   protection off, or no hash synced yet, the check passes (fail open, as for
   the MSI).
4. **Start the uninstaller.** The agent copies its binary to a new
   directory under the OS's temp folder and starts the copy as
   `sentinelgo agent-uninstall-run`, detached so stopping the service
   doesn't stop it:
   - Linux: a transient unit (`systemd-run --unit sentinelgo-uninstall-…`),
     outside the service's cgroup.
   - macOS: a new session (`setsid`), outside the process group launchd
     kills.
   - Windows: `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`, breaking away
     from the service's job when it can. Not a scheduled task: its
     definition would hold the token on disk.

   The token reaches the copy only for `msi`, on its standard input, never on
   its command line.
5. **Report** (§3, then §4) and return.
6. **The uninstaller** waits 20 seconds, then runs its plan and logs each
   step (never the token) to `%ProgramData%\SentinelGo\agent-uninstall.log`
   or `/var/log/sentinelgo-uninstall.log`:
   - **`msi`:** `msiexec /x {ProductCode} /qn UNINSTALL_TOKEN=<token>
     /l*v %ProgramData%\SentinelGo\uninstall.log`. The MSI stops and removes
     the service and the binary; its `uninstall-check` passes with the
     token. The token is on msiexec's command line for that moment, as #566
     already accepts: an MSI custom action can't read stdin. If msiexec
     fails, the uninstaller stops there and the agent stays installed.
   - **`windows_service`:** stop the `SentinelGo` service and wait for it,
     delete it, remove its event log source.
   - **`macos_pkg` / `launchd`:** `launchctl bootout system
     /Library/LaunchDaemons/com.sentinelgo.agent.plist`, remove the plist
     and `/var/log/sentinelgo.log`. For the pkg also `pkgutil --forget
     com.sentinelgo.agent`.
   - **`systemd`:** `systemctl stop` and `disable sentinelgo`, remove the
     unit, `systemctl daemon-reload`.
   - **Then on every OS:** what `sentinelgo -uninstall` cleans up (DLP
     session helpers, the scan account `sentinelgo-scan`, threat hunting
     data, the upload inspection proxy setting and CA), the update
     watchdog's boot job, and the agent's folders: the binary's folder and
     the config's (`/opt/sentinelgo`; `Program Files\SentinelGo`, and
     `C:\SentinelGo` left by versions before #636). A folder is removed only if it is named
     `SentinelGo`.
   - It leaves MDM enrollment alone: the console unenrolls separately
     (`mdm-unenroll`).

## Not covered

- **Active local admin grants (#388).** Their backup OS job runs
  `sentinelgo local-admin expire`, which is gone after the uninstall. The
  console should end active grants before it queues `agent-uninstall`.
- **A Linux service user** that `install.sh` created (`sentinelgo`) stays,
  as it does after `install.sh uninstall` unless the admin asks.
