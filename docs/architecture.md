<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Arafat Zahan (@kuasha420) -->
<!-- Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL) -->
<!-- Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework) -->

# Architecture — `@agyis-labs/discord-connector` (`agyis-dc`)

## 1. Layered Module DAG

Strict acyclic dependency direction enforced by `scripts/check-fitness.ts`:

```text
Layer 0 (Pure Contracts & Security Primitives):
  src/config/*    (paths, channel & DM policy RBAC schema/validation)
  src/security/*  (fail-closed Discord redactor, untrusted-content framing, error sanitizer)
  src/discord/permissions.ts, src/discord/types.ts, src/discord/validation.ts

Layer 1 (Auth & Transport Core):
  src/auth/*      (SecretStore: keyring -> 0600 file -> env, bot identity verification)
  src/discord/rate-limiter.ts  (bounded LRU buckets, 50 req/s global gate, 429 & 401/403 breaker)
  src/discord/client.ts        (REST v10 fetch wrapper, timeouts, redacted errors)

Layer 2 (Domain Engines):
  src/discord/reader.ts        (guilds, channels, forums/threads, paginated history, reply chains)
  src/discord/dm.ts            (opt-in bot DM resolution POST /users/@me/channels, list, read, query, reply)
  src/discord/dm-inbox.ts      (bounded 0600 local DM inbox & pending opt-in queue store)
  src/discord/dm-optin.ts      (!optin / !optout consent processor, operator approve/reject, unread cursors)
  src/discord/gateway.ts       (zero-dep Discord Gateway v10 WebSocket DM listener, DIRECT_MESSAGES intent only)
  src/discord/attachments.ts   (expiry/refresh-urls, SSRF allowlist, streaming cap, magic sniff, 0600 TTL staging)
  src/discord/writer.ts        (triple-gated opt-in reply/react/forum post, dryRun default, allowed_mentions=[])

Layer 3 (Integration Surfaces):
  src/telemetry/* (optional audit.v2 JSONL metadata exporter — zero message body or secret leakage)
  src/mcp/*       (zero-dep stdio JSON-RPC 2.0 MCP server, read-only default + opt-in write profile)
  src/commands/*  (CLI subcommands, strict argv parsing rejecting --token)

Layer 4 (Entrypoints):
  src/cli.ts, src/index.ts
```

## 2. Security Controls

1. **Bot-Only Enforcement**: Every authenticated session checks `GET /users/@me` (`bot === true`) and fails closed on non-bot accounts.
2. **Channel & Bot DM Scoped RBAC (`~/.config/agyis-discord/policy.json`, mode `0600`)**:
   - `defaultAction: "deny"`
   - Guild evaluation order: `denyChannels` → exact `channel_id` → parent `forum/text channel` (when `includeChildThreads: true`) → `defaultAction`.
   - Bot DM evaluation (`type: 1` channels never fall back to `policy.guilds`; `type: 3` Group DMs are rejected): `dms.enabled` (`false` by default) → `dms.denyUsers` → `dms.users[recipientUserId]` (with optional pinned `channelId` verification).
   - Self-service DM opt-in (`agyis-dc dm listen`): connects outbound over native WebSocket (`DIRECT_MESSAGES` intent `1 << 12` only) to capture `!optin` / `!optout` consent commands and approved-user unread cursors in `${DISCORD_DATA_DIR}/dm-inbox.json` (`0600`, bounded max 500 entries, metadata-only with redacted notes). Operators approve/reject pending users exclusively via CLI (`agyis-dc dm approve` / `reject`); invite codes are stored strictly as SHA-256 digests (`inviteCodeSha256`) verified in constant time.
   - Modes: `read` < `read_attachments` < `write_reply` < `write_thread` (DMs support `read` < `read_attachments` < `write_reply`).
3. **Triple-Gated Writes & Guarded Approved-Channel Posting**:
   - Write operations require `policy.allowWrite === true` (`policy set-write --enable`), channel mode `write_reply`/`write_thread` (tracked via `policy list-approved --write-only`), AND runtime `--enable-write` / `DISCORD_CONNECTOR_ALLOW_WRITE=1`.
   - Default `dryRun: true` and `allowed_mentions: { parse: [] }`. MCP write tools enforce a two-step preview → single-use `confirmToken` (`requireDryRunConfirmation: true`, 5-minute TTL bound to `(tool, channelId, payloadHash)`).
   - Per-channel sliding-window spam cap (`maxWritesPerMinute: 5`) + duplicate-payload suppression (`duplicateWindowSeconds: 60`) enforced in stateful MCP/library `OutboundWriteGuard` sessions, code-fence-aware long-message chunking (`--split`, `<= 5` chunks), structured embeds, own-message edits (`edit`), text-channel thread creation (`create-thread`), and guarded file uploads (`--attach`, `<= 10 MiB` cumulative, blocking `.env`/`*.pem`/`*.key`/`.dirtyroom/` + all non-binary secret scans and requiring `DISCORD_UPLOAD_ROOT` via MCP).
   - Every write attempt (dry-run, denied, error, or live) is appended as metadata-only `audit.v2` JSONL to `${DISCORD_DATA_DIR}/write-audit.jsonl` (`0600`).
4. **Secret Hygiene**: Never accepts `--token` on argv; resolves OS keyring (`secret-tool` / `security`) → `0600` non-symlink token file in `0700` dir → `DISCORD_BOT_TOKEN` env var; redacts bot tokens, webhook URLs, signed CDN query tokens, and host paths fail-closed.
5. **Safe Attachment Staging**: Metadata-only on reads; explicit staging validates `cdn.discordapp.com`/`media.discordapp.com` HTTPS-only, disables off-host redirects, strips `Authorization`, enforces `25 MiB` per-file streaming cap + `100 MiB` quota + `24h` TTL, checks magic bytes (blocking ELF/PE/Mach-O/scripts by default), sanitizes filenames, writes `0600` files inside `0700` dir, and offers `--copy-to-browser-ref <artifactDir>` for Antigravity's `browser_sandbox/references/`.

## 3. Antigravity & Agyis-Harness Surfaces

- `plugin/plugin.json`: Antigravity plugin manifest (`agy plugin validate --strict ./plugin`).
- `plugin/mcp_config.json`: Launches stdio MCP server via `${PLUGIN_ROOT}` and `${PLUGIN_DATA}` with zero inline credentials.
- `plugin/skills/discord-connector/SKILL.md`: Progressive-disclosure skill for least-privilege setup, RBAC policy management, pagination, attachment staging, and prompt-injection hygiene.
- `agyis-dc messages --output <path>`: Optional `audit.v2` JSONL metadata export (appended `0600`, redacted, zero raw message bodies, zero core coupling to `agyis-harness`).
