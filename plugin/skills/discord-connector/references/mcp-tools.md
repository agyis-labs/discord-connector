<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Arafat Zahan (@kuasha420) -->
<!-- Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL) -->
<!-- Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework) -->

# MCP Tool Surface & Client Wiring Reference

## 1. Read-Only Tools (Always Registered — 7 Tools)

| Tool | Required Args | Key Optional Args | Policy Mode Required |
| :--- | :--- | :--- | :--- |
| `discord_status` | *(none)* | `verifyAuth: boolean` | None |
| `discord_list_guilds` | *(none)* | *(none)* | None |
| `discord_list_channels` | `guildId` | *(none)* | Allowlisted channels only |
| `discord_list_threads` | `channelId` | `includeActive`, `includePublicArchived`, `includeJoinedPrivateArchived`, `includeAllPrivateArchived`, `maxPages` | `read` |
| `discord_read_messages` | `channelId` | `limit`, `before` / `after` / `around`, `maxPages`, `hydrateReplies`, `replyDepth` | `read` |
| `discord_get_message` | `channelId`, `messageId` | *(none)* | `read` |
| `discord_stage_attachment` | `channelId`, `messageId`, `attachmentId` | `copyToBrowserRefArtifactDir` (requires `DISCORD_BROWSER_REF_ROOT`) | `read_attachments` |

## 2. Opt-In Write Tools (Gated — 5 Tools)

Registered **only** when `policy.allowWrite === true` **and** `--enable-write` / `DISCORD_CONNECTOR_ALLOW_WRITE=1`. All default to `dryRun: true` (mints single-use `confirmToken`), enforce `allowed_mentions: { parse: [] }`, block outbound secrets, and log to `write-audit.jsonl`.

| Tool | Required Args | Key Optional Args | Policy Mode Required |
| :--- | :--- | :--- | :--- |
| `discord_post_reply` | `channelId` | `content`, `replyToMessageId`, `embeds[]`, `splitLongMessages`, `attachmentPaths[]` (requires `DISCORD_UPLOAD_ROOT`), `idempotencyKey`, `allowDuplicate`, `confirmToken`, `dryRun` | `write_reply` |
| `discord_edit_message` | `channelId`, `messageId` | `content`, `embeds[]`, `idempotencyKey`, `allowDuplicate`, `confirmToken`, `dryRun` | `write_reply` |
| `discord_add_reaction` | `channelId`, `messageId`, `emoji` | `idempotencyKey`, `allowDuplicate`, `confirmToken`, `dryRun` | `write_reply` |
| `discord_create_forum_post` | `forumChannelId`, `title`, `content` | `appliedTagIds[]`, `embeds[]`, `attachmentPaths[]`, `idempotencyKey`, `allowDuplicate`, `confirmToken`, `dryRun` | `write_thread` |
| `discord_create_thread` | `channelId`, `name` | `fromMessageId`, `autoArchiveDuration` (`60`/`1440`/`4320`/`10080`), `idempotencyKey`, `allowDuplicate`, `confirmToken`, `dryRun` | `write_thread` |

## 3. Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `DISCORD_CONNECTOR_ALLOW_WRITE=1` | Runtime write gate (must also have `policy.allowWrite=true` and channel `write_reply`/`write_thread`). |
| `DISCORD_UPLOAD_ROOT` | Required directory root to allow `attachmentPaths` uploads via MCP (also enforced by CLI if set). |
| `DISCORD_BROWSER_REF_ROOT` | Required artifact root to allow `copyToBrowserRefArtifactDir` via MCP. |
| `DISCORD_CONFIG_DIR` / `DISCORD_POLICY_PATH` | Override config directory or `policy.json` path (default `~/.config/agyis-discord/policy.json`). |
| `DISCORD_DATA_DIR` / `DISCORD_STAGING_DIR` / `DISCORD_WRITE_AUDIT_PATH` | Override data dir, staging dir, or `write-audit.jsonl` path (default `~/.local/share/agyis-discord/`). |
| `DISCORD_BOT_TOKEN` | Ephemeral CI/env fallback (prefer OS keyring or `0600` file via `agyis-dc auth set`). |

## 4. Portable Stdio MCP Client Configs

### Read-Only Profile (Default — Any MCP Client)
```json
{
  "mcpServers": {
    "discord": {
      "type": "stdio",
      "command": "node",
      "args": ["/path/to/discord-connector/plugin/dist/cli.mjs", "mcp"]
    }
  }
}
```

### Opt-In Approved-Channel Posting Profile
```json
{
  "mcpServers": {
    "discord": {
      "type": "stdio",
      "command": "node",
      "args": ["/path/to/discord-connector/plugin/dist/cli.mjs", "mcp", "--enable-write"],
      "env": {
        "DISCORD_CONNECTOR_ALLOW_WRITE": "1",
        "DISCORD_UPLOAD_ROOT": "/path/to/allowed-uploads"
      }
    }
  }
}
```
