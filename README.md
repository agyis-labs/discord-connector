<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Arafat Zahan (@kuasha420) -->
<!-- Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL) -->
<!-- Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework) -->

# `@agyis-labs/discord-connector` (`agyis-dc`)

Independent, least-privilege, read-first connector built on Discord's official **REST API v10 (Bot API)**, shipping a portable **stdio MCP server** and **Agent Plugins 1.0.0** ([agent-plugins.org](https://agent-plugins.org)) + **Google Antigravity** plugin.

Works with **Google Antigravity**, **Agyis-Harness**, **Claude Code**, **Cursor**, **OpenAI Codex**, **VS Code / GitHub Copilot**, **OpenCode**, or any standard stdio MCP client — with **zero runtime dependencies**.

- **Microsite**: [agyis-labs.github.io/discord-connector](https://agyis-labs.github.io/discord-connector/)

> **Independence notice**: `@agyis-labs/discord-connector` is an independent third-party open-source project by Purrfect Software Limited (`agyis-labs`). It integrates exclusively through Discord's official Bot REST API v10 and is not affiliated with, endorsed by, or sponsored by Discord Inc.

---

## Why Use This Instead of Generic Discord MCP Servers?

- **Official Bot API Only**: Authenticates strictly with `Authorization: Bot <token>` and fails closed if `GET /users/@me` returns `bot !== true` (zero self-bot / user-token risk).
- **Read-First by Default (`66560`)**: Default OAuth2 invite requests only `VIEW_CHANNEL | READ_MESSAGE_HISTORY` (`66560`) and exposes only **12 read-only MCP tools**.
- **Channel & Opt-In Bot DM RBAC (`policy.json`, `0600`)**: `defaultAction: "deny"` — unlisted guild channels stay hidden, and bot DMs are disabled by default (`dms.enabled: false`) until explicitly enabled. Supports both manual per-user allowlisting and a zero-dependency Discord Gateway v10 DM listener (`agyis-dc dm listen`) with `!optin` / `!optout`, pending operator approval (or hashed `invite_code`), and local `0600` unread inbox tracking (`dm-inbox.json`).
- **Guarded Approved-Channel Posting**: Posting requires three independent gates (`policy.allowWrite=true` + channel mode + `--enable-write` / `DISCORD_CONNECTOR_ALLOW_WRITE=1`), defaults to `dryRun: true` with a **single-use `confirmToken`** over MCP, locks `allowed_mentions: { parse: [] }` (zero accidental `@everyone` pings), enforces per-channel spam & duplicate caps, blocks outbound secrets, and logs every write attempt to `write-audit.jsonl` (`0600`).
- **Safe Attachment Staging & Uploads**: Message reads return metadata only (no auto-downloads). Staging enforces Discord CDN allowlists, `25 MiB` streaming caps, executable magic-byte blocking, and `0600` TTL/quota quarantine; outbound uploads block `.env`, `*.pem`, `*.key`, `.dirtyroom/`, and embedded secrets across all non-binary files.
- **Secret Hygiene & Untrusted-Content Framing**: Rejects `--token` on CLI argv, stores tokens via stdin in OS keyring (`secret-tool` / macOS `security -i`) or `0600` file, redacts tokens/webhooks/CDN signatures fail-closed, and wraps Discord text in `trust: "untrusted_external_content"` envelopes to resist indirect prompt injection.

---

## 5-Minute Getting Started

Requires **Bun `>= 1.2.0`** (to build/develop) and/or **Node.js `>= 22.5`** (to run the bundled MCP server).

### 1. Clone & Build
```bash
git clone https://github.com/agyis-labs/discord-connector.git
cd discord-connector
bun install
bun run verify          # typecheck + AST fitness gate + hermetic tests + plugin/dist/cli.mjs
```

### 2. Create & Invite a Least-Privilege Discord Bot
1. Go to the [Discord Developer Portal](https://discord.com/developers/applications) → **New Application** → **Bot** tab.
2. Under **Privileged Gateway Intents**, turn **ON** **Message Content Intent** and click **Save Changes** (required so Discord returns message bodies, embeds, and attachments via REST).
3. Generate your least-privilege invite URL (`66560` read-only, or `--profile reply` / `--profile forum-write` if you want guarded posting later):
   ```bash
   bun run src/cli.ts invite --client-id <YOUR_APP_CLIENT_ID> --profile read --json
   ```
4. Open the generated URL to invite the bot to your server.

### 3. Store the Bot Token Securely & Approve Channels
```bash
# Store token via stdin into OS keyring (or chmod 600 file; --token on argv is blocked)
printf '%s' "$DISCORD_BOT_TOKEN" | bun run src/cli.ts auth set --json
bun run src/cli.ts auth check --json

# Initialize fail-closed channel policy (defaultAction: "deny")
bun run src/cli.ts policy init --json

# Approve one or more channels / forums
bun run src/cli.ts policy allow-channel --guild <GUILD_ID> --channel <CHANNEL_ID> --mode read --note "engineering digest"
bun run src/cli.ts policy allow-channel --guild <GUILD_ID> --channel <FORUM_ID> --mode read_attachments --note "bug reports"

# Verify health
bun run src/cli.ts doctor --verify-auth --json
```

### 4. Install the Plugin or Wire into Any MCP Client

**Antigravity & Agent Plugins 1.0.0 (`agent-plugins.org`)**:
```bash
bun run build:plugin
agy plugin validate --strict ./plugin
agy plugin install ./plugin
```
The `plugin/` directory ships both **`plugin/mcp.json`** (standard `agent-plugins.org` v1.0.0) and **`plugin/mcp_config.json`** (Antigravity native fallback), plus the bundled `discord-connector` skill.

**Claude Code / Cursor / Codex / OpenCode / Any Stdio MCP Client**:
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
*(To enable guarded posting over MCP, add `"--enable-write"` to `args`, set `"DISCORD_CONNECTOR_ALLOW_WRITE": "1"` in `env`, run `agyis-dc policy set-write --enable`, and approve target channels with `--mode write_reply` or `--mode write_thread`.)*

---

## Starter Prompts (First-Time Setup)

Once the plugin/skill is installed, you can paste prompts like these straight into your AI agent:

- *"Check my Discord connector status (`discord_status`), verify my bot identity, and list which servers and approved channels I currently have access to."*
- *"Generate a read-only (`66560`) Discord bot invite URL for my application ID `123456789012345678` and walk me through enabling Message Content Intent."*
- *"Run `agyis-dc doctor --verify-auth` and tell me if my bot has any over-privileged `ADMINISTRATOR` roles or missing intents."*
- *"Approve channel `1432411920131948644` in guild `1421553423886581936` for read-only + attachment staging, and show me my current approved channel list."*

## Day-to-Day Prompts

### Reading, Digests & Triage
- *"Summarize the last 50 messages in our approved `#psl-general` channel and highlight any open blockers or action items."*
- *"List active and recently archived threads in our `psl-engineering` forum and give me a 1-line status for each."*
- *"Read the full reply chain in thread `1503753621958033649` (hydrate replies) and draft a technical summary of the decisions made."*
- *"Check if anyone attached a screenshot or error log in the latest bug report thread; stage the PNG safely so we can inspect it."*

### Guarded Posting to Approved Channels (Preview → Confirm)
- *"Draft a release update embed for our approved `#releases` channel summarizing today's commits (show me the `dryRun` preview first before posting)."*
- *"Looks good — go ahead and post it using the confirm token."*
- *"Edit the status message we just posted (`1585715404767100961`) to mark the deployment as complete and add a ✅ reaction."*
- *"Create a new thread off message `1585715404767100961` named 'v0.2.0 Rollout Notes' (preview first)."*
- *"Split this long changelog cleanly across Markdown code fences and preview how it chunks before posting to our approved `#announcements` channel."*

### Governance & Hygiene
- *"List all channels currently approved for writing (`policy list-approved --write-only`) and revoke write access from `#psl-connector-test`."*
- *"Disable global writes (`policy set-write --disable`) and prune expired staged attachments."*

---

## CLI Quick Reference (`agyis-dc`)

```bash
bun run src/cli.ts --help
bun run src/cli.ts status --manifest --json
bun run src/cli.ts invite --client-id <ID> --profile read|read-private-archives|reply|forum-write --json
bun run src/cli.ts auth <set|check|clear> [--backend auto|keyring|file] --json
bun run src/cli.ts policy <init|show|allow-channel|deny-channel|set-write|list-approved|check|set-dm|allow-dm|deny-dm|list-dms|check-dm> [options] --json
bun run src/cli.ts guilds --json
bun run src/cli.ts channels --guild <GUILD_ID> --json
bun run src/cli.ts threads --channel <CHANNEL_OR_FORUM_ID> --json
bun run src/cli.ts messages --channel <CHANNEL_ID> --limit 100 --hydrate-replies --json
bun run src/cli.ts dm list [--unread-only] [--resolve] [--include-latest] --json
bun run src/cli.ts dm requests [--status pending|approved|rejected|opted_out|all] --json
bun run src/cli.ts dm approve --user <USER_ID> [--mode read|read_attachments|write_reply] --json
bun run src/cli.ts dm reject --user <USER_ID> [--deny] --json
bun run src/cli.ts dm mark-read --user <USER_ID> --json
bun run src/cli.ts dm read --user <USER_ID> --limit 50 --hydrate-replies --json
bun run src/cli.ts dm query [--user <USER_ID>] [--contains "deploy"] [--from-user-only] [--unread-only] [--since <ISO>] --json
bun run src/cli.ts dm reply --user <USER_ID> --content "Hello" --enable-write [--send] --json
bun run src/cli.ts dm listen [--no-auto-ack]
bun run src/cli.ts attachments <stage|prune> [options] --json
bun run src/cli.ts post --channel <CHANNEL_ID> --content "Hello" [--embed-title "..."] [--split] [--attach ./file.txt] --enable-write [--send] --json
bun run src/cli.ts edit --channel <CHANNEL_ID> --message <MSG_ID> --content "Updated" --enable-write [--send] --json
bun run src/cli.ts react --channel <CHANNEL_ID> --message <MSG_ID> --emoji "✅" --enable-write [--send] --json
bun run src/cli.ts forum-post --channel <FORUM_ID> --title "Title" --content "Body" --enable-write [--send] --json
bun run src/cli.ts create-thread --channel <CHANNEL_ID> --name "Thread" [--from-message <MSG_ID>] --enable-write [--send] --json
bun run src/cli.ts doctor --verify-auth --json
```

Optional standalone binary build:
```bash
bun run build:bin
./dist/agyis-dc --version
```

---

## Documentation

- [Bundled Skill & MCP Playbook](plugin/skills/discord-connector/SKILL.md)
- [MCP Tool & Client Config Reference](plugin/skills/discord-connector/references/mcp-tools.md)
- [Architecture](docs/architecture.md)
- [Ecosystem Audit](docs/ecosystem-audit.md)
- [Agent Operating Rules](AGENTS.md)

## License

Apache-2.0 — Copyright (c) 2026 Arafat Zahan (@kuasha420). See [LICENSE](LICENSE).
