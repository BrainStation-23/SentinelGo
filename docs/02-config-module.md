# SentinelGo — Config Module (`internal/config`)

Every tunable the agent reads at startup, plus its identity and
credentials. Loaded by `config.Load(path)`, persisted by
`Config.SaveAtomic` into the sealed state file `agent.state`, validated by
`Config.ValidateConfiguration`.

> **See also:** the runtime flow that consumes this config in
> [`docs/08-project-overview.md`](08-project-overview.md). The CLI flag
> that points to it (`-config <path>`) is in
> [`docs/01-main-module.md`](01-main-module.md).

## File location

| OS            | Default config path                                       |
| ------------- | --------------------------------------------------------- |
| Windows       | `C:\Program Files\SentinelGo\.sentinelgo\config.json`     |
| Linux         | `/opt/sentinelgo/.sentinelgo/config.json`                 |
| macOS         | `/opt/sentinelgo/.sentinelgo/config.json`                 |
| (fallback)    | `$HOME/.sentinelgo/config.json`                           |

Override with `-config <path>` on any subcommand. The config path names
the data folder; the agent itself reads and writes `agent.state` next to it.

## Sealed state and imports (#636)

- **`agent.state`** holds everything the agent persists. `SaveAtomic`
  marshals the config to JSON and seals it with `internal/seal`:
  DPAPI (machine scope) on Windows, `systemd-creds --with-key=host` on
  Linux when it is available (root, systemd 250+), AES-256-GCM with a key
  kept in the System keychain on macOS. Where no backend is available the
  blob is stored with the `Plain` marker, logged once. The file is created
  admin-only (`WriteSecretFile`: a fresh temporary file with the ACL set at
  creation, then a rename, and on Linux and macOS a sync of the folder).
  On Windows it is read only when SYSTEM or an administrator owns it and
  no one else can write it; on Linux and macOS the data folder is root's,
  under `/opt/sentinelgo`, and the file isn't checked.
- **`config.json`** is an import. When one exists at the config path (or,
  when there is none, in the pre-#636 Windows folder) and its SHA-256 differs from the
  `import_hash` stored in the state, `Load` merges it over the state. The
  fields it lists win; the rest stay. After the agent has signed in and its
  agent info was accepted, the scheduler calls `RetireImports`, which
  deletes an import the saved state holds, except in a folder where a
  self-update still waits for its health check. Until then a rollback to
  the previous version still finds it.
- **The pre-#636 Windows folder** (`C:\SentinelGo\.sentinelgo`) is used
  only while the migration is due (`legacy_retired` unset in the state)
  and only if it and `C:\SentinelGo` are plain folders, not junctions, that
  SYSTEM or an administrator owns and no one else can write. Any user can
  create that folder once the agent no longer keeps it, and the updater
  trusts the marker it finds there. With no old folder, or once
  `RetireImports` removed it, `legacy_retired` is set and the folder is
  never read again.
- **Changing a setting by hand:** write a `config.json` with just that
  field (for example `{"dlp_enabled": false}`) as an administrator or
  root, then restart the service.
- **Windows folder move:** the data folder moved from
  `C:\SentinelGo\.sentinelgo` to `C:\Program Files\SentinelGo\.sentinelgo`.
  A `-config` naming the old path (services registered by older installers)
  maps to the new one. On first start the agent copies the old folder's
  trusted files that are not there yet (not `config.json`, which is
  imported, nor locks, temporary files or a pending self-update's files).
  While the old folder exists the updater keeps its marker and health
  files there, where the previous version's watchdog looks. `RetireImports`
  removes the old folder once no self-update is pending.

## On-disk file format

A normal JSON object. The exact field set depends on what was changed
at runtime — many fields are `omitempty` in code, so absent fields are
replaced with defaults on the next load.

```json
{
  "supabase_url":             "https://<your-project>.supabase.co",
  "device_id":                "ab12cd34ef567890",
  "agent_id":                 "0f1e2d3c4b5a6978",
  "agent_secret":             "<redacted>",
  "access_token":             "<jwt>",
  "refresh_token":            "<jwt>",

  "github_owner":             "BrainStation-23",
  "github_repo":              "SentinelGo",
  "current_version":          "v2.1.10",
  "auto_update":              true,
  "auto_update_interval":     "24h0m0s",

  "update_interval":          "5m0s",
  "agent_info_update_interval": "5m0s",
  "log_flush_interval":       "5m0s",

  "enable_task_polling":      true,
  "task_polling_interval":    "5m0s",
  "task_execution_interval":  "5m0s",
  "task_db_path":             "",

  "log_storage_enabled":      true,
  "audit_logs_enabled":       true,
  "software_sync_enabled":    true,
  "dlp_enabled":              true,
  "yara_enabled":             true,
  "admin_password_rotation_enabled": true,
  "edge_function_url":        ""
}
```

`current_version` is reconciled on every `config.Load` to the build-time
`Version` (`-ldflags "-X sentinelgo/internal/config.Version=..."`) so the
agent never reports a version it is not actually running — see
[Building](../01-main-module.md#building). The updater compares
`config.Version` when deciding whether to apply a release.

## Field reference

| JSON key                    | Go type     | Default                | Purpose                                                |
| --------------------------- | ----------- | ---------------------- | ------------------------------------------------------ |
| `supabase_url`              | `string`    | (none — required)      | Project URL the agent posts to. Validated as http(s).  |
| `device_id`                 | `string`    | 16 hex chars (random)  | Persistent host identifier. Generated on first run.    |
| `agent_id`                  | `string`    | 16 hex chars (random)  | Maps to the `agent_uuid` DB column. Generated on first run. |
| `agent_secret`              | `string`    | `""`                   | Shared secret used by `agent-login`.                   |
| `access_token`              | `string`    | `""`                   | JWT issued by `agent-login`.                           |
| `refresh_token`             | `string`    | `""`                   | JWT used to mint a new `access_token`.                 |
| `current_version`           | `string`    | build-time `Version`   | Overwritten on load from compiled-in `Version`; used for inventory/logging. |
| `auto_update`               | `bool`      | `true`                 | Enables startup + scheduled release checks (see [`docs/07`](07-updater-module.md)). |
| `auto_update_interval`      | `Duration`  | `"1h0m0s"`             | Cadence of the scheduler `auto-update` task.           |
| `update_interval`           | `Duration`  | `"5m0s"`               | Legacy software-sync interval (kept for back-compat).  |
| `agent_info_update_interval`| `Duration`  | `"5m0s"`               | How often `internal/service/agent` pushes inventory.   |
| `log_flush_interval`        | `Duration`  | `"5m0s"`               | Audit-log batch flush interval.                        |
| `enable_task_polling`       | `bool`      | `true`                 | Enables the Supabase task queue poller.                |
| `task_polling_interval`     | `Duration`  | `"5m0s"`               | Task queue poll cadence.                               |
| `task_execution_interval`   | `Duration`  | `"5m0s"`               | Cadence of the task executor sweep.                    |
| `task_db_path`              | `string`    | `""`                   | Override the SQLite task-store path (testing only).    |
| `log_storage_enabled`       | `bool`      | `true`                 | Enables local audit-log persistence.                   |
| `audit_logs_enabled`        | `bool`      | `true`                 | Enables the audit-log upload service. `false` is a local kill switch the server cannot override. |
| `server_config`             | `object`    | absent                 | Written by the agent: the last server-sent settings block. See [Server-side settings](#server-side-settings-server_config). |
| `software_sync_enabled`     | `bool`      | `true`                 | Enables software-inventory upload.                     |
| `dlp_enabled`               | `bool`      | `true`                 | Local DLP kill switch. `false` turns DLP off on this device whatever the server says. With `true`, DLP still stays off until the server sends an enabled policy. |
| `yara_enabled`              | `bool`      | `true`                 | Local threat hunting (YARA) kill switch. `false` keeps scans and scan workers off on this device whatever the server says; the agent reports state `disabled` and the console shows it as "disabled locally". With `true`, scans still stay off until the server sends an enabled bundle. See [yara.md](yara.md). |
| `admin_password_rotation_enabled` | `bool` | `true` | Local kill switch for local admin password rotation (Windows). `false` stops rotations on this device whatever the server says, and the agent reports state `disabled`. With `true`, nothing rotates until the server sends an enabled policy. See [admin-password-rotation.md](admin-password-rotation.md). |
| `edge_function_url`         | `string`    | `""`                   | Optional override for the `agent-software` Edge Fn URL. |

## Duration fields

Any `Duration` field accepts either a string (`"5m"`, `"24h"`,
`"1h30m"`) or a raw number of nanoseconds on the way in. On the way
out, durations are always serialised as strings. `time.ParseDuration`
is used for the string form, so the usual Go duration units apply
(`ns`, `us`, `ms`, `s`, `m`, `h`).

## Environment variable overrides

There is **no broad `SENTINELGO_*` env-var layer.** The only env var
the config package reads is `SENTINELGO_VERSION`, used in `init()` as
the fallback value for the `Version` package variable (which in turn
becomes `current_version` on first save):

```go
func init() {
    if Version == "" {
        Version = getEnvOrDefault("SENTINELGO_VERSION", "v2.1.10")
    }
}
```

This is meant for build pipelines that want to stamp a version into
the binary before `make release`. Everything else must live in the
JSON file.

## Validation

`Config.ValidateConfiguration()` (and its unexported twin
`validateConfig()`) returns an error if:

- `supabase_url` is empty, **or** does not parse as an http(s) URL with a host,
- `device_id` is empty,
- `update_interval`, `log_flush_interval`, or `task_polling_interval` resolves to `<= 0`.

`Load` does **not** call `validateConfig` — validation runs on `Save`
and on demand. `main_integration.Start()` invokes
`ValidateConfiguration` itself before the lock file is acquired (see
[`docs/08`](08-project-overview.md#4-runtime-execution-flow)).

## Server-side settings (`server_config`)

The console can change some agent behaviour on enrolled devices
(#466, sentinel-ops#902). `agent_get_tasks` and the `agent_enqueue*`
replies carry a `config` block (see
[supabase-api-contract.md](supabase-api-contract.md#server-sent-agent-settings)).
The agent applies a block only when its `version` is newer than the one
it applied last, saves it in the state as `server_config` (so a
restart keeps it) and logs one line per changed value. Running
components follow within one task poll; nothing restarts.

| Server key                | Overrides                  | Clamp       | Effect at runtime |
|---------------------------|----------------------------|-------------|-------------------|
| `audit_logs_enabled`      | `audit_logs_enabled` (ANDed) | —         | `false`: the audit-log pipeline stops, its upload queue is dropped, checkpoints are kept ("Audit logs disabled by server"). `true` again: collection restarts from the checkpoints. |
| `task_polling_interval`   | `task_polling_interval`    | 10s – 24h   | The task loop resets its ticker. |
| `log_flush_interval`      | `log_flush_interval`       | 30s – 24h   | The log collection loop resets its ticker. |
| `software_sync_interval`  | `update_interval`          | 5m – 24h    | The scheduler retimes `software-sync`. |
| `services_sync_interval`  | `services_update_interval` | 5m – 24h    | The scheduler retimes `services-collect`. |
| `packages_sync_interval`  | none (default 6h)          | 15m – 24h   | The package syncer reads it on its next tick, at most 15 minutes later. |

The local fields are never rewritten: the getters (`GetTaskPollingInterval`,
`GetAuditLogsEnabled`, ..., `Effective`) return the server's value when it
sent one, else the local one. A local `audit_logs_enabled: false` is a
kill switch the server cannot turn back on (like `dlp_enabled`). Import a
`config.json` of `{"server_config": null}` and restart to fall back to the
local values until the next block arrives. One-shot CLI commands never apply a
block; only the running service does.

## Persistence

`Config.Save()` and `Config.SaveAtomic()` do the same thing: marshal,
seal, and write `agent.state` through `WriteSecretFile` (a new temporary
file created admin-only, synced, then renamed over the state). They never
write `config.json`.

## What this doc does not cover

- The auth flow that *populates* `access_token` / `refresh_token` —
  see [`docs/06-service-module.md`](06-service-module.md).
- The on-disk `current_version` semantics relative to the updater —
  see [`docs/07-updater-module.md`](07-updater-module.md).
- The Supabase row layout these fields map to — see the project-level
  schema in `docs/PROJECT_CONTEXT.md` (Phase D pending).
