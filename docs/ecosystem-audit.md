<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Arafat Zahan (@kuasha420) -->
<!-- Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL) -->
<!-- Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework) -->

# Ecosystem Audit — `@agyis-labs/discord-connector`

This document summarizes the Phase 0 ecosystem audit performed prior to implementing `@agyis-labs/discord-connector`.

## 1. Official Discord Platform & REST API v10

- **Auth & ToS Boundary**: Discord Terms of Service prohibit automating normal user accounts ("self-bots"). Official automation requires a Bot Account created via the Discord Developer Portal (`Authorization: Bot <token>`).
- **Transport Selection**: REST API v10 is the right v1 surface for a deterministic, least-privilege local CLI and stdio MCP server (no public TLS endpoint required for Ed25519 HTTP Interactions; no always-on WebSocket Gateway daemon). Gateway streaming and HTTP Interactions remain optional future phases.
- **64-Bit Permission Flags (`BigInt` Required)**: Bit positions `>= 31` overflow 32-bit JS signed integers, so all bitmask math uses `BigInt`:
  - `VIEW_CHANNEL` (`1n << 10n` = `1024n`) + `READ_MESSAGE_HISTORY` (`1n << 16n` = `65536n`) = **`66560n`** (`0x10400`) — Read-Only Default.
  - `+ MANAGE_THREADS` (`1n << 34n`) = **`17179935744n`** — needed only to list *all* private archived threads (write-capable flag; prefer `users/@me/threads/archived/private` for joined threads).
  - Opt-in Reply (`RO | SEND_MESSAGES | SEND_MESSAGES_IN_THREADS | ADD_REACTIONS | EMBED_LINKS`) = **`274877992000n`**.
  - Opt-in Forum Post + Attachments (`Reply | CREATE_PUBLIC_THREADS | ATTACH_FILES`) = **`309237763136n`**.
- **Privileged `MESSAGE_CONTENT` Intent**: Applies to both Gateway events and REST `GET /channels/{id}/messages`. Without it, `content`, `embeds`, `attachments`, and `components` are masked to empty values (except mentions/DMs).
- **Pagination & Forum Channels**:
  - `GET /channels/{id}/messages`: `limit` (`1–100`), mutually exclusive `before` / `after` / `around` snowflakes. Forum post IDs are thread channel IDs.
  - `GET /guilds/{id}/threads/active`: guild-wide active threads (filter by `parent_id`).
  - `GET /channels/{id}/threads/archived/public`: requires `READ_MESSAGE_HISTORY`, returns `{ threads, members, has_more }` ordered by `archive_timestamp` desc, paginated via ISO8601 `before`.
  - `GET /channels/{id}/users/@me/threads/archived/private`: joined private archived threads without `MANAGE_THREADS`.
- **Rate Limits & Signed CDN URLs**:
  - Dynamic headers: `X-RateLimit-Bucket`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset-After`, `X-RateLimit-Scope` (`user` | `global` | `shared`), 50 req/s global ceiling, `HTTP 429` `retry_after`.
  - CDN attachment URLs carry time-limited `?ex=&is=&hm=` signatures (~24h). Store `(channel_id, message_id, attachment_id)` and refresh via `POST /attachments/refresh-urls` or message re-fetch.

## 2. Open-Source Discord MCP Servers & CLI Tools

Surveyed implementations (`IQAIcom/mcp-discord`, `barryyip0625/mcp-discord`, `v-3/discordmcp`, `OrygnsCode/discord-mcp`, `SaseQ/discord-mcp`, `hanweg/mcp-discord`, `center2055/AdvancedDiscordMCP`, `DiscordChatExporter.Cli`) revealed common ecosystem gaps:
- **OWASP MCP Top 10 Risks**: `MCP01` (token exposure via CLI argv `--token`, inline `mcp_config.json`, or logs), `MCP03` (mutable tool metadata / poisoning), `MCP06` (indirect prompt injection from untrusted multi-user Discord messages paired with unrestricted send tools), `MCP10` (unbounded history dumps without channel allowlists).
- **Missing Guardrails**: Nearly all surveyed MCP servers delegate RBAC solely to coarse Discord server roles, lack client-side channel allowlists, lack dynamic `X-RateLimit-Bucket` queuing, and do not implement SSRF-safe, size-capped, magic-byte-checked attachment staging.

## 3. Google Antigravity & `agyis-labs` Contracts

- **Antigravity Plugin Bundle**: `plugin.json` manifest, `mcp_config.json` with `${PLUGIN_ROOT}` and `${PLUGIN_DATA}` variable expansion (auto-namespaced), `skills/<name>/SKILL.md` (`agentskills.io` v1.0 progressive disclosure), validated via `agy plugin validate --strict`.
- **Browser Sandbox Contract**: Sandboxed browser subagent inspects staged references via `<artifactDir>/browser_sandbox/references/<single-segment-filename>` only.
- **Sibling `agyis-labs` Conventions**: Bun `>= 1.2.0` + Node 24 parity, zero runtime dependencies, strict TypeScript (`exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, zero `any`), AST `scripts/check-fitness.ts`, `bun build --compile` single-file CLI binary, zero core coupling to `agyis-harness`.
- **Ecosystem Redaction Gap**: Existing `agyis-harness` and `opencode-connector` redactors did not include Discord bot-token, webhook-URL, or signed-CDN-query rules; `@agyis-labs/discord-connector` implements them day-1 and schedules upstream follow-ups.
