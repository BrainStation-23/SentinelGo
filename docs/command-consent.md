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
| `custodian` | the device's custodian, in the portal; the agent trusts the server | `sentinelgo -consent-mode custodian` as root or Administrator (installers: `CONSENT_MODE=custodian`) |

The mode lives in `consent_mode` next to `config.json`. Like the config, only
root or SYSTEM and Administrators can write it. A missing, unreadable or
damaged file counts as `owner`, the stricter mode.

Use `custodian` for devices without an interactive owner, such as Linux
servers with no desktop. An `owner` device with no usable desktop keeps its
requests pending until they expire (72 h, server side).

## Enforcement

An OS enforces local consent, and advertises `command_consent_v1`, only once
its dialog works there: Windows first, then macOS, then Linux
(`consent.PromptSupported`). Until then the OS stays on the old-agent path:
the owner approves in the portal, and the agent runs request tasks as the
server sends them. Custodian mode never needs a local click.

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

## The dialog (next)

The request fetch, hash checks, owner matching and `agent_report_consent` are
in `internal/consent` (`FetchRequests`, `Request.Verify`, `OwnerMatches`,
`Report`). The per-OS dialog in the owner's session comes next, starting with
Windows. That change also wires the fetch into the task poll, sets
`PromptSupported` and advertises `command_consent_v1` on that OS.

- **Show:** `phase = approve` is shown as a request. `phase = confirm` is shown
  as "You requested 'X', approved by Y. Run now?".
- **Who sees it:** only a console session whose user matches `owner.os_users`.
  The match ignores case and a `DOMAIN\` prefix.
- **What it shows:** the full script and variable values, behind "View script".
