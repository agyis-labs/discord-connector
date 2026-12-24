<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Arafat Zahan (@kuasha420) -->
<!-- Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL) -->
<!-- Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework) -->

# AGENTS.md — Canonical Agent Rules (`@agyis-labs/discord-connector`)

This file defines the canonical engineering and security invariants for all humans and AI agents working on `@agyis-labs/discord-connector` (`agyis-dc`).

---

## 1. Explicit Verification Commands

Run all commands below after your final edit and observe exit code `0` before reporting completion:

```bash
bun run typecheck                               # Strict TypeScript check (tsc --noEmit)
bun run check:fitness                           # AST architectural fitness gate (DAG, LOC, TS & OSS hygiene)
bun test                                        # 100% hermetic Bun test suite (zero live network / host config reads)
bun run src/cli.ts --version                    # Verify package name and version
bun run src/cli.ts --help                       # Verify CLI command registry
bun run src/cli.ts status --manifest --json     # Verify zero-IO manifest output
bun run src/cli.ts invite --client-id 123456789012345678 --json
```

When the Antigravity CLI (`agy`) is installed, also validate the bundled plugin:

```bash
agy plugin validate --strict ./plugin
```

---

## 2. Day-1 Security & Discord Compliance Invariants

1. **Official Bot API Only (Zero Self-Bot / User Tokens)**
   - Authenticate exclusively with official Discord Bot tokens (`Authorization: Bot <token>`).
   - Verify `GET /users/@me` returns `bot === true` and fail closed immediately otherwise.
   - Never support or accept user tokens, browser cookies, or self-bot endpoints.

2. **Least-Privilege Read-First + Triple-Gated Writes**
   - Default invite bitmask is **`66560`** (`VIEW_CHANNEL | READ_MESSAGE_HISTORY`) using `BigInt` math (`1n << 10n | 1n << 16n`).
   - Channel-scoped local RBAC (`~/.config/agyis-discord/policy.json`, mode `0600`) defaults to `defaultAction: "deny"`.
   - Write operations (CLI and MCP) require all three gates: (a) `policy.allowWrite === true`, (b) channel policy mode `write_reply` or `write_thread`, and (c) runtime flag `--enable-write` / `DISCORD_CONNECTOR_ALLOW_WRITE=1`. All write calls default to `dryRun: true` and `allowed_mentions: { parse: [] }`.

3. **Secret Hygiene & Fail-Closed Redaction**
   - Reject `--token`, `-t`, and `--bot-token` on CLI argv immediately without echoing the argument.
   - Load tokens in order: OS keyring (`secret-tool` / macOS `security`) → `0600` non-symlink file inside `0700` dir → `DISCORD_BOT_TOKEN` env var.
   - Redact Discord Bot tokens, `Authorization: Bot ...` headers, Discord Webhook URLs, signed CDN query params (`ex`/`is`/`hm`), and host paths across all errors, logs, CLI outputs, MCP responses, and telemetry.
   - Never embed raw tokens in `plugin/mcp_config.json` or repo files.

4. **Untrusted Content Framing & Safe Attachment Staging**
   - All Discord-authored text (messages, nicknames, forum titles, embeds) returned via MCP MUST be wrapped in an explicit untrusted-data envelope (`trust: "untrusted_external_content"`).
   - Message listing returns attachment metadata only (never auto-downloads binaries).
   - Attachment staging MUST enforce HTTPS + strict Discord CDN host allowlist (`cdn.discordapp.com`, `media.discordapp.com`), reject off-host redirects, strip `Authorization` headers, enforce streaming byte caps, sniff magic bytes (blocking executables/scripts by default), sanitize filenames, write `0600` files in `0700` dir, and prune by TTL/quota.

5. **Rate-Limit Backoff & Bounded State**
   - Honor dynamic `X-RateLimit-Bucket`, `X-RateLimit-Remaining`, `X-RateLimit-Reset-After`, `X-RateLimit-Scope`, global `50 req/s` ceiling, and `429 retry_after`.
   - Trip a fail-fast invalid-request circuit breaker on `401` and bounded rolling `401`/`403` counts.
   - Bound all in-memory caches/maps (`Map`/`Set` LRU or max size).

---

## 3. Code Quality & Boundaries

- **Zero Runtime Dependencies**: Keep `package.json` `dependencies` empty. Use standard Web `fetch` and `node:*` APIs so both Bun `>= 1.2` and Node `>= 22.5` run cleanly.
- **Strict TypeScript**: Zero `any`, zero `@ts-ignore`/`@ts-expect-error`, zero empty `catch {}`, zero CommonJS `require()`/`module.exports`.
- **Zero Core Coupling to `agyis-harness`**: Interoperate solely through standard Antigravity plugin manifests, `SKILL.md`, stdio MCP, and redacted `audit.v2` JSONL.
- **Public OSS Hygiene**: Never commit personal usernames, hostnames, absolute home directory paths, tokens, or `.dirtyroom/` references.
