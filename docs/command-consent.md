# Command consent on the device

Every command a person starts needs two parties: one on the admin side and one
on the device side (#581, VAPT 1.1 finding #6). On a device with an
interactive owner, the device side approves **on the device**. The agent then
runs the task only with a matching **local** record of that click, plus a
30-minute grace period. A row written straight into the database, with a forged
approval, therefore doesn't run anything on an owner device.

Console side: Compliance-OS#1277 (tracked in Compliance-OS#1282).

## Contract

The agent ↔ console interface is **Agent contract v1** in
[Compliance-OS#1277](https://github.com/BrainStation-23/Compliance-OS/issues/1277):

| § | What |
|---|---|
| §1 | capability `command_consent_v1` and the reported `consent_mode` |
| §2 | `script_sha256`, `payload_json` and `payload_sha256`: the exact bytes |
| §3 | `agent_get_consent_requests()`: requests waiting for the owner |
| §4 | `agent_report_consent(...)`: the owner's decision |
| §5 | the consent fields of each `agent_get_tasks()` item, and enforcement |
| §6 | shared fixtures, copied into `internal/service/task/testdata/consent-v1/` |

Changes are additive only. Anything else needs a `v2` capability and sign-off
from both owners. The fixtures are copies: don't reformat them, and refresh them
from Compliance-OS `scripts/fixtures/agent-consent-v1/` when the console
changes them.

## Provenance

Every v1 task carries `provenance`: `request` (a person started it), `policy`,
`remediation` or `housekeeping`. The executor refuses any other value before the
task is marked executing, **including a missing key or `null`**. That covers
native tasks and the read-only build too.

Because of this, the first agent release with it has to wait until the console
release that sends `provenance` (Compliance-OS#1283) is installed on the
servers. Until then, an agent with this change refuses every task.

## Modes

`consent_mode` is reported with `capabilities` in the inventory. It's pinned on
the device; nothing the server sends changes it.

| Mode | Who approves | Set by |
|---|---|---|
| `owner` (default) | the device's owner, on the device | nothing: it's the default |
| `custodian` | the device's custodian, in the portal; the agent trusts the server | `sentinelgo -consent-mode custodian` as root or Administrator; installers: MSI `CONSENT_MODE=custodian`, `install.sh` / `install.bat` `--custodian` |

The mode lives in `consent_mode` next to `config.json`. Like the config, only
root or SYSTEM and Administrators can write it. A missing, unreadable or
damaged file counts as `owner`, the stricter mode.

Use `custodian` for devices without an interactive owner, such as Linux
servers with no desktop. An `owner` device with no usable desktop keeps its
requests pending until they expire (72 h, server side).

## Enforcement

An OS enforces local consent, and advertises `command_consent_v1`, only once
its dialog works there (`consent.PromptSupported`, from
`consent/dialog.Available`; a test keeps the capability in step). That's
**Windows** (#584), **macOS** (#586), and **Linux with zenity or kdialog
installed** (#587). The check runs each time, so installing a tool later is
picked up without a restart. Elsewhere, such as a Linux server with no desktop,
the device stays on the old-agent path: the owner approves in the portal, and
the agent runs request tasks as the server sends them. Custodian mode never
needs a local click. The read-only build neither asks nor enforces, and doesn't
advertise it.

Where it's enforced, a task with `provenance = request` runs only if all of these hold:

1. The local store has an `allow` entry for its `request_id`. If not, the task
   fails with `result.error_code = consent_missing`.
2. The entry's `script_sha256` and `payload_sha256` equal the task's, and the
   bytes received hash to them. If not, the task fails with `consent_mismatch`
   and the entry is discarded.
3. `now >= decided_at + max(grace_minutes, 30) min`. `decided_at` is the local
   clock at the click, and the 30-minute floor is compiled in
   (`consent.MinGrace`). Before then the task is **held**: it stays `assigned`
   in the local task database and is checked again on every pass, including
   after a restart.

Each check runs before the task is marked executing. The script is downloaded
or read into memory and checked before it's written, so a refused script never
reaches the disk. A consent is used once: the entry is deleted when its task
starts.

For every task, whatever its provenance:

- When `payload_json` is non-null, it must hash to `payload_sha256`, and it's
  written to `payload.json` byte for byte, never re-serialised. It also becomes
  the payload the agent reads `timeout_minutes` and `retry_on_failure` from.
- When `script_sha256` is set, the script bytes must match it.

## Local consent store

`consent_store.json`, next to `config.json`, has the same permissions as the
config. Only the service writes it. The session helper that shows the dialog
hands the click to the service over its IPC and never touches the file.

Each entry holds `request_id`, `script_sha256`, `payload_sha256`, `decision`,
`decided_at` (local clock), `os_user`, `grace_minutes` and `reported`.

A damaged store is treated as "no consent", never as consent.

Entries are reconciled against each `agent_get_consent_requests()` answer:

- An entry whose decision wasn't reported yet is dropped when its request is no
  longer listed (cancelled, expired or decided in the portal).
- A reported `allow` stays until its task runs, because the task arrives after
  the request leaves the list.
- Anything older than 7 days is dropped.

## The dialog (Windows, macOS, Linux)

On each task poll (default every 5 minutes), in owner mode, the service runs
`consent.Runner`:

1. **Fetch.** It calls `agent_get_consent_requests()` (§3), reconciles the
   store, and resends any decision the server hasn't accepted yet.
2. **Check the bytes.** For each request without a local decision, it reads
   the script: the inline body, or the `path` downloaded from
   `command-scripts`. It then checks the script and `payload_json` against the
   request's hashes. On a mismatch nothing is shown, and the request is only
   logged.
3. **Find the owner.** It looks up the session at the console
   (`WTSGetActiveConsoleSessionId` on Windows; on macOS, the owner of
   `/dev/console`; on Linux, `loginctl`'s active session on seat0, which must
   be a local, active user session. On macOS and Linux its uid is the helper's
   session) and the user the OS
   reports for that session's helper connection. It asks only if that user is in
   `owner.os_users` (case-insensitive, with or without `DOMAIN\`). Otherwise
   the request waits, and the portal shows "waiting for the owner to sign in".
4. **Ask.** The helper shows a WinForms dialog: *IT request: "Clear Teams
   cache"*, who asked and when, the reason, and **View script**, **Allow** and
   **Deny**.
   - **View script** opens a read-only window with the full script and its
     variables. The script reaches PowerShell through stdin, the other text
     through environment variables.
   - A `confirm` request reads *You requested "X", approved by Y. Run it now?*
   - **macOS:** an AppleScript `display dialog` (`osascript`) with **View
     script**, **Deny** and **Allow**. Deny is the default button, so Return
     never allows a command. The title and message come through environment
     variables. **View script** writes the script and its variables to a 0600
     file in the user's own temp folder and opens it in Quick Look
     (`qlmanage -p`). The file is deleted when the preview closes, and the
     question is asked again.
   - **Linux:** `zenity`, or `kdialog` where zenity isn't installed, from fixed
     paths, with the text as plain arguments and never through a shell.
     - **zenity:** `--question` with **Allow**, **Not now**, **Deny** and
       **View script**. `--no-markup` shows the request's text as written,
       and `--default-cancel` makes Return answer Not now.
     - **kdialog:** a menu with Allow, Deny and View script.
     - **Closing the window:** neither tool can tell this from its cancel
       button, so cancel is never Deny. Closing is a dismiss, asked again
       later.
     - **View script:** shows a 0600 temp file in `--text-info` (zenity) or
       `--textbox` (kdialog), then asks again.
5. **Record and report.** On Allow or Deny, the service records the entry
   (local clock, the OS user, the server's `grace_minutes`) and reports it
   with `agent_report_consent` (§4).
   - On success, the entry is marked reported.
   - A final refusal (`hash_mismatch`, `not_pending`, `expired`, `not_owner`,
     `P0002`, `42501`) discards it, so nothing can run on it.
   - Network errors are retried on the next poll.
6. **Ask again.** A dialog closed or left unanswered (it closes after
   15 minutes) is asked again after 2 hours, or straight away when the owner
   comes back to the console: the next sign-in, unlocking the screen, or
   switching back to their session.
   - **Locked screen:** nobody is asked while the console's screen is locked.
     Windows reads the session's lock state (`WTSSessionInfoEx`), macOS reads
     `CGSSessionScreenIsLocked` from `ioreg`, and Linux reads logind's
     `LockedHint`. Where the OS can't tell, the screen counts as unlocked.
   - **Unlock:** while a request waits, the service looks at the console
     every 30 seconds. A return to it fetches the requests and asks at once,
     without waiting for the next task poll.

The helper only returns a choice. The service took the hashes from its own
check, so a helper can't change what's allowed.

## The badge (Windows, macOS, Linux)

While requests wait for the owner, a badge shows them how many: an icon with
a red count in the notification area (Windows), a shield and the count in the
menu bar (macOS), or a StatusNotifierItem in the tray (Linux desktops). Its
tooltip names the command when one waits. Clicking it asks again at once,
without waiting for the 2 hours; the service decides, so a click in another
session or behind the lock screen does nothing, and clicks within 5 seconds
fetch once.

- **Where it comes from.** After each poll the service counts the requests
  for the console user that have no local decision, and sends the count to
  that session's helper (`tray` over the IPC). A decision lowers it at once.
  When the console changes, the old session's badge is removed. Behind the
  lock screen the badge stays as it was. Turning consent off removes it.
- **Its own process.** The helper runs the badge as `sentinelgo
  consent-tray`, only while the count is above 0. The helper writes the state
  to its stdin, and it writes `open` to its stdout for a click. It exits
  when the helper closes its stdin, so it never outlives the helper. A crash
  or hang there costs only the badge; one that exits on its own is started
  again 5 minutes later at the earliest. The helper removes the badge while
  it has lost the service.
- **Windows:** `Shell_NotifyIcon` from a message-only window, drawn at the
  tray's size (per-monitor DPI aware), added again when Explorer restarts.
  New icons start in the overflow area until the user pins them.
- **macOS:** an `NSStatusItem` through purego, with the
  `exclamationmark.shield.fill` symbol (macOS 11+) and no Dock icon. AppKit
  runs on the main thread, which `main`'s init locks for this subcommand.
- **Linux:** a StatusNotifierItem on the session bus (`godbus`), with the
  icon as pixmaps. KDE Plasma, Xfce, Cinnamon, MATE, Budgie, LXQt, and Ubuntu's
  GNOME (its AppIndicator extension) show it; plain GNOME doesn't. Without a
  `StatusNotifierWatcher` the badge process exits and the owner is asked by
  the dialog alone. It registers again when the desktop shell restarts.
- The read-only build has no badge: it doesn't ask for consent.

The macOS pkg takes no options: run
`sudo /opt/sentinelgo/sentinelgo -consent-mode custodian` after installing it.
