<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Arafat Zahan (@kuasha420) -->
<!-- Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL) -->
<!-- Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework) -->

# `@agyis-labs/discord-connector` (`agyis-dc`)

Official, least-privilege, read-first **Discord REST API v10** connector, stdio **MCP server**, and **Google Antigravity plugin** targeting **Agyis-Harness** and the **agyis-labs** ecosystem.

## Security Guarantees

- **Official Bot API Only**: Authenticates strictly via `Authorization: Bot <token>` and fails closed if `GET /users/@me` returns `bot !== true` (zero self-bot / user-token support).
- **Least-Privilege Permissions (`BigInt`)**: Default read-only OAuth2 invite bitmask **`66560`** (`VIEW_CHANNEL | READ_MESSAGE_HISTORY`) with explicit `Message Content Intent` checklists and `ADMINISTRATOR` permission warnings.
- **Channel-Scoped Local RBAC**: `~/.config/agyis-discord/policy.json` (mode `0600`, symlink-rejected) defaults to `defaultAction: "deny"` with explicit per-channel modes (`read`, `read_attachments`, `write_reply`, `write_thread`), `includeChildThreads`, and winning `denyChannels`.
- **Triple-Gated Opt-In Writes**: Write tools and CLI commands are disabled by default; enabling them requires (1) `policy.allowWrite === true`, (2) channel mode `write_reply`/`write_thread`, and (3) `--enable-write` / `DISCORD_CONNECTOR_ALLOW_WRITE=1`. All writes default to `dryRun: true`, `allowed_mentions: { parse: [] }`, and block outbound secret patterns.
- **Secret Hygiene & Zero Transcript Leakage**: Rejects `--token` / `-t` on CLI argv; resolves OS keyring (`secret-tool` / macOS `security -i`) → `0600` non-symlink file → `DISCORD_BOT_TOKEN` env var; redacts Discord bot tokens, webhook URLs, signed CDN query signatures (`ex`/`is`/`hm`), and host paths fail-closed.
- **Dynamic Rate-Limit Scheduler & Circuit Breaker**: Tracks per-route `X-RateLimit-Bucket` hashes in a bounded LRU cache (`256` entries), enforces the `50 req/s` global ceiling, honors `429` `retry_after` (`global` | `user` | `shared`), and trips an immediate `401` / rolling `401`/`403` invalid-request breaker.
- **Safe Attachment Staging**: Message reads return attachment metadata only. Explicit staging refreshes expiring CDN links (`POST /attachments/refresh-urls`), enforces HTTPS + `cdn.discordapp.com`/`media.discordapp.com` allowlist with zero off-host redirects and stripped `Authorization` headers, enforces streaming byte caps (`25 MiB` default), blocks executable magic bytes/extensions by default, sanitizes filenames, writes `0600` files in `0700` dir with `100 MiB` quota / `24h` TTL pruning, and supports Antigravity `browser_sandbox/references/` staging.
- **Zero Runtime Dependencies & Zero `agyis-harness` Coupling**: Built Bun-first (`>= 1.2.0`) with Node `>= 22.5` parity and `bun build --compile` single-file binary support.

## Quickstart

```bash
bun install
bun run verify
bun run src/cli.ts --help
bun run src/cli.ts invite --client-id 123456789012345678 --json
```

### Configure Bot Token & Channel Allowlist

```bash
# 1. Store Bot token via stdin (OS keyring or chmod 600 file; never pass --token on argv)
printf '%s' "$DISCORD_BOT_TOKEN" | bun run src/cli.ts auth set

# 2. Verify Bot identity (fails closed on non-bot user tokens)
bun run src/cli.ts auth check --json

# 3. Initialize fail-closed channel RBAC policy and allowlist a channel/forum
bun run src/cli.ts policy init
bun run src/cli.ts policy allow-channel --guild <GUILD_ID> --channel <CHANNEL_ID> --mode read

# 4. Read threads and paginated history
bun run src/cli.ts threads --channel <FORUM_ID> --json
bun run src/cli.ts messages --channel <CHANNEL_ID> --limit 100 --hydrate-replies --json

# 5. (Opt-in) Approve a channel for guarded posting (dry-run default, audit logged)
bun run src/cli.ts policy set-write --enable
bun run src/cli.ts policy allow-channel --guild <GUILD_ID> --channel <CHANNEL_ID> --mode write_reply --note "release updates"
bun run src/cli.ts policy list-approved --write-only --json
bun run src/cli.ts post --channel <CHANNEL_ID> --content "Release v0.2.0 live" --embed-title "Status" --enable-write --json
bun run src/cli.ts post --channel <CHANNEL_ID> --content "Release v0.2.0 live" --embed-title "Status" --enable-write --send --json
```

### Build Standalone Binary & Install Antigravity Plugin

```bash
bun run build:bin
./dist/agyis-dc --version
agy plugin validate --strict ./plugin
```

## Documentation

- [Ecosystem Audit](docs/ecosystem-audit.md)
- [Architecture](docs/architecture.md)
- [Agent Operating Rules](AGENTS.md)

## License

Apache-2.0 — Copyright (c) 2026 Arafat Zahan (@kuasha420). See [LICENSE](LICENSE).
