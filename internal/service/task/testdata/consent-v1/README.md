# Agent contract v1 fixtures (#1277, SentinelGo#581)

Example responses for **Agent contract v1** in BrainStation-23/Compliance-OS#1277. Both sides test against these exact bytes:

- The console tests them in `scripts/verify_command_consent.sql` (`bun run test:command-consent-sql`). The live responses must have the same keys, and the payload pair must hash as stated.
- The agent's tests use copies in SentinelGo `internal/service/task/testdata/consent-v1/`.

| File | Contract section |
|---|---|
| `get-consent-requests.json` | §3, `agent_get_consent_requests()` |
| `get-tasks.json` | §5, `agent_get_tasks()`. One task from a request, and one housekeeping task with the v1 fields set to `null` |
| `payload-sha256.json` | §2. A known `payload_json` string and its `payload_sha256` |

Don't reformat these files. Changes are additive only: a new optional field is fine, but renaming or removing one needs a `v2` capability.
