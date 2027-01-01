# File DLP: support runbook

For support and IT staff during the file DLP pilot (#430) and after it. It covers how to turn file DLP off on one device, where quarantined files go, how to give one back, and how to check what the device is doing. What file DLP covers on each platform is in [dlp-file-coverage.md](dlp-file-coverage.md).

Paths below use the default install. `<config dir>` is the agent's data folder:

| OS | `<config dir>` |
|---|---|
| Windows | `C:\Program Files\SentinelGo\.sentinelgo` (`C:\SentinelGo\.sentinelgo` before #636) |
| Linux, macOS | `/opt/sentinelgo/.sentinelgo` |

Everything here needs an administrator (Windows) or root (`sudo`, Linux and macOS): the folder is readable only by them and SYSTEM/root.

## Which switch to use

| Situation | Use | Reach | Undo |
|---|---|---|---|
| File DLP is stopping people working across the org | Console: Settings → Data protection → File DLP rollout → **Turn file DLP off now** | Online devices within a minute, others at their next policy poll. Clipboard DLP keeps running | Turn it on again in the console, for the pilot ring first |
| A policy blocks too much, but recording is fine | Console: put the device out of the blocking ring, or turn audit-only back on | Next policy poll | Undo it in the console |
| One device, now, whatever the server says (offline, or before the console change arrives) | The **emergency switch** `dlp-files-off` (below) | That device, within about 2 seconds, no restart | Delete the file |
| All DLP on one device, clipboard included | A `config.json` of `{"dlp_enabled": false}` in `<config dir>`, then restart the service | That device, after the restart | The same with `true`, and restart |

## The emergency switch: `dlp-files-off`

An empty file named `dlp-files-off` in `<config dir>` turns file DLP off on that device. The agent checks for it every 2 seconds, so no restart is needed. The server can't turn it back on.

Turn it on:

```powershell
# Windows (elevated PowerShell)
New-Item -ItemType File "C:\Program Files\SentinelGo\.sentinelgo\dlp-files-off"
```

```sh
# Linux, macOS
sudo touch /opt/sentinelgo/.sentinelgo/dlp-files-off
```

Turn it off: delete the same file.

While it exists:

- The file hooks (fanotify on Linux, `ReadDirectoryChangesW` on Windows, FSEvents on macOS) stop judging files. Nothing is held, quarantined or deleted, and no file events are recorded.
- Files the session helpers hand over (Windows network shares and sync folders) are ignored.
- Removable drives the agent made read-only (`untrusted_devices`) become writable again.
- Process taint stops, and with it taint blocks (`network_control.taint_block`).
- Upload inspection stops redirecting uploads to the inspection proxy.
- On macOS, the Endpoint Security client stops (whatever `dlp-endpoint-security` says).
- The status reports the hook as `disabled_locally`, and each file channel as `unsupported:disabled_locally`, so the console shows the device as degraded rather than protected.

What it does **not** stop:

- **Blocked apps** (`network_control.blocked_apps`, Windows). Those WFP filters stay. Turn network controls off in the console, or stop the service (the filters live in a dynamic WFP session and disappear with the agent).
- Clipboard DLP. Use `dlp_enabled: false` for that.

## macOS: the Endpoint Security switch `dlp-endpoint-security`

On a Mac running from `SentinelGo.app`, blocking copies before they land is off until a file named `dlp-endpoint-security` exists in `<config dir>` (#694). The agent checks for it every 2 seconds.

```sh
# observe: judge every copy, block nothing, count what would have been blocked
echo observe | sudo tee /opt/sentinelgo/.sentinelgo/dlp-endpoint-security
# enforce: refuse copies a block policy matches
echo enforce | sudo tee /opt/sentinelgo/.sentinelgo/dlp-endpoint-security
# off
sudo rm /opt/sentinelgo/.sentinelgo/dlp-endpoint-security
```

Start with `observe` and read `files.blocking` in the status (`would_block`, `answer_p99_ms`, `answer_max_ms`) before `enforce`. A policy still has to block, and audit-only has to be off, for either mode to run. If the status says `unavailable:crash_loop`, the agent ended three times in a day while the client was running: collect the agent's log, then write the switch file again to try once more.

## The local switch: `dlp_enabled`

`"dlp_enabled": false` turns all DLP off on the device, clipboard included, whatever the server says. The agent keeps its settings encrypted in `agent.state`, so you set it by importing it: write a `config.json` containing only `{"dlp_enabled": false}` to `<config dir>` (as an administrator or root). The agent merges it into its state when the service starts and deletes the file once it has reported in, so restart it:

```powershell
# Windows
Restart-Service SentinelGo
```

```sh
# Linux
sudo systemctl restart sentinelgo
# macOS
sudo launchctl kickstart -k system/com.sentinelgo.agent
```

## Quarantine

With `on_close_violation: quarantine` and audit-only off, a file that violates a policy after it was written is copied into the quarantine folder, and only then removed from where it was written. In audit-only the file stays where it is, and the event says `would_have: quarantined`.

| | |
|---|---|
| Where | `<config dir>/dlp-quarantine` (Windows `C:\Program Files\SentinelGo\.sentinelgo\dlp-quarantine`; Linux and macOS `/opt/sentinelgo/.sentinelgo/dlp-quarantine`) |
| Who can read it | root / SYSTEM and Administrators only (the folder is `0700` on Linux and macOS; on Windows it inherits the config folder's SYSTEM and Administrators-only permissions) |
| File names | `<UTC time>-<volume id>-<file id>-<original name>`, for example `20261113T080512Z-2049-1835012-q3-forecast.xlsx`. The original folder isn't kept |
| How long | 30 days. Older entries are removed when a new file arrives |
| Size | At most 1 GiB. When a file doesn't fit, it **isn't removed**. The event then says `monitored`, and the service log says "the quarantine folder is full" |

`on_close_violation: delete` removes the file without a copy. Nothing can be restored from a delete.

### Give a quarantined file back

1. **Find the event** in the console (DLP events, filter by device and channel). It has the time, the destination (drive label, share, sync folder), the file's SHA-256 and, depending on the evidence mode, its name.
2. **Find the file** in the quarantine folder by the time and name:

   ```powershell
   # Windows
   Get-ChildItem "C:\Program Files\SentinelGo\.sentinelgo\dlp-quarantine" | Sort-Object LastWriteTime
   ```

   ```sh
   # Linux, macOS
   sudo ls -lt /opt/sentinelgo/.sentinelgo/dlp-quarantine
   ```

3. **Check that it's the right file**: its SHA-256 must equal the event's `file.sha256`.

   ```powershell
   Get-FileHash -Algorithm SHA256 "C:\Program Files\SentinelGo\.sentinelgo\dlp-quarantine\<name>"
   ```

   ```sh
   sudo sha256sum /opt/sentinelgo/.sentinelgo/dlp-quarantine/<name>   # Linux
   sudo shasum -a 256 /opt/sentinelgo/.sentinelgo/dlp-quarantine/<name>   # macOS
   ```

4. **Stop it being quarantined again.** Copying it back to the same destination is judged like any other write. Either approve an exception for the file in the console (it is keyed by the file's hash, user and channel), trust the device or share, or give the file back somewhere file DLP doesn't watch, and let the user move it. That is not a removable drive, a share or a sync folder; OneDrive often syncs Documents and Desktop, so check before using them.
5. **Copy it out** as an administrator, drop the timestamp and ids prefix from the name, and give the user ownership of the copy (Windows: the copy belongs to Administrators; Linux and macOS: `sudo chown <user> <file>`).
6. **Delete the quarantined copy** once the user has the file.

## Check what a device is doing

On the device:

```sh
sentinelgo dlp status          # add -json for the same as JSON
```

Run it as administrator or with `sudo`. It reads only local state and works offline. For file DLP it shows:

- the cached bundle's files module: enabled, audit-only, `on_close_violation`, `untrusted_devices`;
- whether the emergency switch is on, and its path;
- how many files are in the quarantine folder, and their total size (never their names).

In the console, the device's DLP tab shows the status the agent last reported:

- each file channel's capability, `supported` or `unsupported:<reason>`;
- the hook's state (`running`, `disabled_locally`, `unavailable:<reason>`) and counters;
- the **pilot summary** `files.summary`: per file channel since the agent started, how many files were recorded, by action and by `would_have`, how many were quarantined or deleted, and which detectors matched. A newer `since` means the agent restarted and its totals started again from zero.
- with upload inspection on, `files.deep_inspection`: the inspection CA, the redirect, the proxy's health and counters, and the uploads to listed sites it **couldn't inspect** (#527). `uninspectable_counts` counts them by reason since the agent started, and `uninspectable_hosts` lists up to 20 hosts, most recent first, each with its reason, how often and when (the host only, never a URL or anything that was sent):
  - `tls_untrusted`: an app got the inspection certificate and refused it, so it pins certificates or doesn't trust the device CA (its own trust store, Firefox without the enterprise-roots policy). It can't reach that site through the proxy at all. Add the site to `bypass` if the app needs it, knowing its uploads then go uninspected.
  - `websocket`: a WebSocket connection to a listed site. It is relayed, but what is sent through it isn't read.
  - `too_large`: a body over `max_file_bytes`, decided by `on_unscannable` (and recorded as `unscannable:too_large` when a policy applies).

  Client-side encrypted uploads (MEGA, Proton) look like any other file and aren't counted.

  When the bundle sets `uploads.inspection.uninspectable_events` (a server that accepts them, Compliance-OS#1041), `tls_untrusted` and `websocket` are also sent as `file.upload` events: `scan.status` `uninspectable:<reason>`, `destination.host`, `action` `monitored`, `severity` `low`, and no file, policy, findings or app (the proxy can't tell which process a connection comes from). The first one for a host and reason is queued at once; the ones after it are folded into one event per 5 minutes with a `repeat_count`, so an app retrying all day is one row per 5 minutes rather than one per connection. That holds when the host is dropped from the 20-host list and comes back, too. Queued events reach the console with the DLP event sync, about once a minute, later while the agent can't authenticate. While the flag is off, uninspectable uploads are counted but not sent, and the first one after it is turned on is queued at once. `too_large` isn't sent this way, because the file policies already record it as `unscannable:too_large`. The counts in the status cover all three either way.

## During the pilot

- Keep `audit_only: true` on the pilot ring for the first two weeks, and read `would_have` per channel and detector before any enforcement (see #430 for the order: read-only removable drives first, then quarantine, never delete first).
- Before switching a policy to block, use the console's impact preview, and check its sample size.
- Every support case where file DLP got in the way: note the device, channel, detector and what was done (switch, exception, restore) on the pilot issue.
