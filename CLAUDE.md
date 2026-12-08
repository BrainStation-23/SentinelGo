# SentinelGo

Cross-platform Go system monitoring agent. Collects OS-level metrics (CPU, memory, disk, network, battery, encryption status) and reports to a Supabase backend via heartbeat loop. Runs as a native service on Linux (systemd), macOS (launchd), and Windows (Service API). Includes automatic self-update from Supabase (signed binaries published by GitHub Actions).

## Build & Test

```bash
make build                        # dev build -> bin/sentinelgo
make test                         # go test ./...
make quality-check                # go vet + golangci-lint
make format-check                 # gofmt check
make pre-release                  # quality gate + build
make release VERSION=vX.Y.Z      # cross-compile all platforms
make check-no-cgo                 # fail if any `import "C"` exists
make verify-cross                 # type-check every target with CGO_ENABLED=0 (both builds)
make build-readonly               # dev read-only build (-tags readonly)
make test-readonly                # tests of the read-only build
make check-readonly               # prove the read-only binaries lack the removed code
```

All builds use `CGO_ENABLED=0`. Version is injected via `-ldflags` from git tags.

## Architecture

```
cmd/
  sentinelgo/          main agent: service lifecycle, CLI, heartbeat loop, updater
  auditlogs/           audit log collection service

internal/
  config/              JSON config loading, env vars, credential storage
  heartbeat/           payload generation and Supabase API calls
  lockfile/            file-based process locking and PID tracking
  osinfo/              cross-platform hardware metrics (platform-specific files)
  service/             auth (session lifecycle, 401 recovery), agent info, enqueue RPCs, tasks
  supabase/            the only Supabase client: RPC, Storage, token refresh, edge functions
  updater/             Supabase release check, signed download, atomic replace, restart
  buildflavor/         build-time feature constants: full build vs read-only build (-tags readonly)
  auditlogs/           audit log collection and forwarding
  dlp/                 Data Loss Prevention: Manager (kill switches, lifecycle) + policy, detect,
                       events, channel (clipboard), session (per-user helpers), ipc, notify,
                       filedlp (file hooks: fanotify / ReadDirectoryChangesW + ETW / FSEvents),
                       scanworker (sandboxed file parsing), uploadproxy
  consent/             command consent (#581): pinned mode, local store, owner dialog, runner
  tray/                the consent badge, run as `sentinelgo consent-tray` by the session helper
  logging/             logging utilities
  models/              shared data models
  constants/           shared constants

scripts/               Release, diagnostics, and pre-release checks
tools/dlprules/        DLP secrets ruleset generator (own go.mod; run via scripts/update-dlp-rules.sh)
release/               Compiled binaries (never edit directly)
```

## Runtime Flow

1. Load config -> acquire lockfile -> init services
2. Authenticate via the agent-login edge function -> store JWT; refresh before expiry
3. Collect osinfo -> send heartbeat -> sleep (default 5m) -> repeat
4. Periodic Supabase release check -> download/verify -> replace binary -> service restart
5. DLP (if `dlp_enabled`): the service-side `dlp.Manager` loads the cached policy bundle, applies the kill switches and has `dlp/session` run one `sentinelgo dlp-session` helper per interactive user session. The helper watches the clipboard, matches in-process and sends only masked evidence back over IPC. The service holds the credentials; helpers never do. `dlp.Syncer` (scheduler task `dlp-policy-sync`) polls `agent_get_dlp_policy`, caches the bundle in `dlp_policy.json` and reports status on the same call

## Key Conventions

- Go module: `sentinelgo`, requires Go 1.25+
- Standard Go layout: `cmd/` for entrypoints, `internal/` for private packages
- Config format is JSON only (not YAML, not TOML)
- Data folder: `/opt/sentinelgo/.sentinelgo/` (Linux/macOS), `C:\Program Files\SentinelGo\.sentinelgo\` (Windows; `C:\SentinelGo\.sentinelgo` is the pre-#636 folder, migrated and then removed). The agent persists its config only as `agent.state`, sealed by `internal/seal` (DPAPI / `systemd-creds` / keychain AES-GCM). `config.json` is a one-time import, deleted once the agent is healthy (#636). Never write secrets to disk unsealed
- Never hardcode Supabase credentials or API keys
- **All Supabase access goes through `internal/supabase`.** No direct HTTP calls to `/rest/v1`, `/storage/v1`, `/auth/v1` or `/functions/v1` elsewhere, and no `supabase-community` SDKs. Classify errors with `supabase.IsUnauthorized` / `IsForbidden` / `IsNotFound` (typed `*supabase.APIError`), never by matching error strings
- Read and write tokens only via `cfg.GetAccessToken` / `GetRefreshToken` / `SetTokens` (enforced by `internal/config/tokenaccess_test.go`)
- Never modify `release/` directory directly; use `make release`
- Service lifecycle managed by `github.com/kardianos/service`
- System metrics collected via `github.com/shirou/gopsutil/v3`

## Rules

- Always build with `CGO_ENABLED=0` for cross-compilation
- **Never add `import "C"` (no cgo).** The agent must stay a static, dependency-free binary that cross-compiles from one host to all platforms. cgo breaks all three: it needs a per-target C toolchain, links dynamically against system libs, and can't cross-compile (e.g. you can't build a macOS binary from Linux). If a feature seems to need a native library, use a subprocess to the OS's CLI or a pure-Go equivalent instead. Example: the audit log collectors read logs via `journalctl -o json` (Linux) and `log show --style ndjson` (macOS) rather than `libsystemd`/`OSLog`. macOS frameworks are reached through `github.com/ebitengine/purego` (clipboard: AppKit; file DLP: FSEvents, `sandbox_init`), Windows APIs through `golang.org/x/sys/windows`.
- **No kernel drivers, system extensions or non-Go helper binaries** (file DLP included, #324). Everything ships in the one `sentinelgo` binary. Where the OS only offers blocking through a driver (Windows file copies), the agent detects and remediates instead and reports that in its capabilities.
- **Why this is a hard rule, not a preference:** under `CGO_ENABLED=0` a cgo file's build constraint silently becomes false, so the file is *excluded* and any fallback (e.g. a stub collector) compiles in its place. The result is missing functionality at runtime, not a build error — exactly the kind of failure that hides for a long time. `make check-no-cgo` enforces this in the pre-release gate.
- **Two builds from one tree: full and read-only (#547).** The read-only build (`-tags readonly`) only reports: no scripts, no device actions, no DLP blocking (matches are monitored), and for now no YARA, notify-user or mdm-enroll. Each is a `const` in `internal/buildflavor`, checked where the feature is registered or wired (`native.Register` in `init`, the executor's script path, `MainIntegration`), so the compiler drops the code. Never turn one into a config value or `-ldflags -X` var: a value can be changed back, a missing function can't. A new feature that runs code or changes the device must be gated the same way; `make test-readonly` (handler allowlist) and `make check-readonly` (symbols) enforce it
- Validate platform-specific code on all targets with `make verify-cross` (compiles every `GOOS/GOARCH` with `CGO_ENABLED=0`). Build tags / `_linux.go`/`_darwin.go`/`_windows.go` suffixes mean a file is only compiled on its OS, so a Windows-only dev never type-checks the Linux file otherwise.
- Be careful with signal handling, startup order, and graceful shutdown (runs as system service)
- Keep error handling explicit; this is a long-running service
- **Never log, store or print clipboard (or any DLP-scanned) content**, including in the emergency log and debug output. DLP evidence carries only detector ids, masked matches, hashes and lengths (an excerpt only when the bundle's `evidence_mode` is `full`)
- Auth tokens auto-refresh; never assume a token is permanently valid. Wrap Supabase calls in `auth.Service.DoWithAuthRetry` so a 401 recovers the session once
- **Changelog entries are fragments, never edits to `CHANGELOG.md`.** A PR with a user-visible change adds `changelog.d/<issue>-<words>.<type>.md` (type `added`/`changed`/`deprecated`/`removed`/`fixed`/`security`) with a `- ` entry; `[Unreleased]` stays empty and releasing folds the fragments in. The required Changelog check enforces it (`make changelog-check`); see `changelog.d/README.md`

## Cross-Platform Considerations

- `internal/osinfo/` contains platform-specific files (build tags or `_linux.go`, `_darwin.go`, `_windows.go` suffixes)
- Any change to osinfo or service packages must be mentally validated against all three platforms
- File paths, permissions, and service management differ per OS
- Test with `GOOS=linux`, `GOOS=darwin`, `GOOS=windows` to catch compilation issues
- The updater must handle binary replacement atomically on all platforms
