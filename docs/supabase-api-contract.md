# Supabase API contract

This is how the Supabase gateway answers the requests the agent makes, and how `internal/supabase` classifies each answer. The classifiers in `internal/supabase/errors.go` (`IsUnauthorized`, `IsForbidden`, `IsNotFound`) are derived from this table.

> **Status: expected behaviour, not yet verified.** The values below come from Supabase's documentation for PostgREST, Storage and GoTrue. Each row must be confirmed by probing **staging** (issue #88): record the observed status and body, then update the classifier lists if anything differs.

## Requests the agent makes

| Operation | Request | `apikey` | `Authorization` |
|---|---|---|---|
| RPC | `POST /rest/v1/rpc/<fn>` | anon key | `Bearer <access token>` |
| Release download | `GET /storage/v1/object/agent-releases/<asset>` | anon key | `Bearer <access token>` |
| Script download | `GET /storage/v1/object/authenticated/command-scripts/<path>` | anon key | `Bearer <access token>` |
| Token refresh | `POST /auth/v1/token?grant_type=refresh_token`, body `{"refresh_token": "..."}` | **anon key** | none |
| Agent login | `POST /functions/v1/agent-login`, body `{"agent_id", "agent_secret"}` | anon key | none |

Storage paths are concatenated verbatim, with no escaping. The updater depends on these URLs never changing.

## Server-sent agent settings

`agent_get_tasks`, `agent_enqueue`, `agent_enqueue_inventory` and `agent_enqueue_audit_logs` add an optional `config` member to their reply (sentinel-ops#902, SentinelGo#466):

```json
"config": { "audit_logs_enabled": false, "task_polling_interval": "30s",
            "log_flush_interval": "2m0s", "software_sync_interval": "15m0s",
            "services_sync_interval": "15m0s", "packages_sync_interval": "1h0m0s",
            "version": 7 }
```

- `version` is monotonic. The agent applies a block only when it is newer than the last one it applied (or the same version, when that was stored by an agent that didn't know `packages_sync_interval` yet), and persists it as `server_config` in `config.json`.
- Durations are Go-style (`"30s"`, `"15m0s"`, `"1h"`). The agent clamps them to `task_polling_interval` ≥ 10s, `log_flush_interval` ≥ 30s, `software_sync_interval` and `services_sync_interval` ≥ 5m, `packages_sync_interval` ≥ 15m (6h when absent), all ≤ 24h; a value that doesn't parse is ignored.
- Unknown members are ignored, and a missing `config` (an older server) changes nothing.
- `audit_logs_enabled: false` stops the agent's audit-log pipeline. A local `audit_logs_enabled: false` in `config.json` stays off whatever the server sends. While the setting is off the server also drops older agents' uploads and answers `{"enqueued": false, "disabled": true}`.

See [02-config-module.md](02-config-module.md#server-side-settings-server_config) for how the agent applies each key.

## MCP servers and agent skills

`agent_get_package_settings` may answer `"ai_tools": true` (SentinelGo#740, SentinelGo#741). The agent then sends the MCP servers and agent skills it finds through `agent_enqueue_ai_tools`, with the same snapshot envelope as `agent_enqueue_packages` and `items` in place of `packages`. Without the key it collects none. It doesn't need `enabled`; `project_scan`, `roots` and `max_depth` apply to both.

The fields of an item are in `internal/service/aitools/aitools.go`. Environment names and values, headers, arguments and a URL's user, path, query and fragment are never sent. Config files that are symbolic links are not read.

## Error responses

| # | Case | Expected status | Expected body | Classification | Verified |
|---|---|---|---|---|---|
| 1 | Refresh with a **user JWT** as `apikey` (what supabase-go sent before P2) | 401 | `{"message":"Invalid API key"}` (gateway) | — (the bug P2 fixes) | ☐ |
| 2 | Refresh with the anon key, valid refresh token | 200 | new `access_token` + `refresh_token` | success | ☐ |
| 3 | Refresh token already rotated out | 400 | `{"code":400,"error_code":"refresh_token_already_used",...}` | terminal → agent-login | ☐ |
| 4 | Unknown/revoked refresh token | 400 | `{"error_code":"refresh_token_not_found",...}` | terminal → agent-login | ☐ |
| 5 | Reusing a rotated refresh token revokes the whole token family? | — | — | — | ☐ |
| 6 | RPC with an **expired** JWT | 401 | `{"code":"PGRST301","message":"JWT expired",...}` | unauthorized | ☐ |
| 7 | RPC with a **malformed** JWT | 401 | `{"code":"PGRST301",...}` | unauthorized | ☐ |
| 8 | RPC denied by a grant/RLS | 403 | `{"code":"42501","message":"permission denied ..."}` | forbidden | ☐ |
| 9 | RPC function missing | 404 | `{"code":"PGRST202",...}` | not found | ☐ |
| 10 | Storage download with an expired JWT | 400 | `{"statusCode":"400","error":"InvalidJWT","message":"..."}` | unauthorized | ☐ |
| 11 | Storage download of a missing object | 400 or 404 | `{"statusCode":"404","error":"not_found","message":"Object not found"}` | not found | ☐ |
| 12 | agent-login with bad credentials | 401 or 403 | function-defined | rejected (needs re-provisioning) | ☐ |
| 13 | agent-login rate limited | 429 | function-defined | not retryable (breaker backs off) | ☐ |

## Classifier lists

- **Unauthorized** (refresh the session and retry once): HTTP 401, or code `PGRST301`, `PGRST302`, `PGRST303`, `InvalidJWT` or `bad_jwt` on any status.
- **Forbidden** (do not refresh): HTTP 403 or code `42501`, unless the code is in the unauthorized list.
- **Not found**: HTTP 404, or code `not_found`, `NoSuchKey`, `NoSuchBucket` or `PGRST202`.

## Fleet check

Search production agent logs for `Auth: refresh attempt ... failed` immediately followed by `agent-login attempt`. Finding that pattern confirms the refresh bug in row 1 is live in the fleet. ☐
