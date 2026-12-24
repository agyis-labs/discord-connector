// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const EMBED_ITEM_SCHEMA = {
  type: "object",
  properties: {
    title: { type: "string", maxLength: 256 },
    description: { type: "string", maxLength: 4096 },
    url: { type: "string" },
    color: { type: "integer", minimum: 0, maximum: 16777215 },
    footerText: { type: "string", maxLength: 2048 },
    timestamp: { type: "string" },
    fields: {
      type: "array",
      maxItems: 25,
      items: {
        type: "object",
        properties: {
          name: { type: "string", minLength: 1, maxLength: 256 },
          value: { type: "string", minLength: 1, maxLength: 1024 },
          inline: { type: "boolean" },
        },
        required: ["name", "value"],
        additionalProperties: false,
      },
    },
  },
  additionalProperties: false,
} as const;

export const READ_ONLY_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "discord_status",
    description:
      "Inspect verified Discord bot identity (bot=true check), local channel-scoped RBAC policy summary, write-gate status, and rate-limiter health.",
    inputSchema: {
      type: "object",
      properties: {
        verifyAuth: {
          type: "boolean",
          description: "Call GET /users/@me to verify bot identity (default: false).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "discord_list_guilds",
    description:
      "List Discord guilds visible to the configured bot along with local policy coverage and ADMINISTRATOR permission warnings.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "discord_list_channels",
    description:
      "List allowlisted channels and forums in a guild according to local policy.json (unlisted channels are hidden).",
    inputSchema: {
      type: "object",
      properties: {
        guildId: { type: "string", description: "Discord guild snowflake ID." },
      },
      required: ["guildId"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_list_threads",
    description:
      "List active, public archived, and joined private archived threads/forum posts under an allowlisted channel or forum.",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string", description: "Parent channel or forum snowflake ID." },
        includeActive: { type: "boolean" },
        includePublicArchived: { type: "boolean" },
        includeJoinedPrivateArchived: { type: "boolean" },
        includeAllPrivateArchived: {
          type: "boolean",
          description: "Requires MANAGE_THREADS permission on the server (default: false).",
        },
        maxPages: { type: "integer", minimum: 1, maximum: 50 },
      },
      required: ["channelId"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_read_messages",
    description:
      "Read paginated message history from an allowlisted channel or thread. Returns attachment metadata only (no auto-download) inside an untrusted_external_content envelope.",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string", description: "Channel or thread snowflake ID." },
        limit: { type: "integer", minimum: 1, maximum: 200 },
        before: { type: "string", description: "Message snowflake cursor (mutually exclusive with after/around)." },
        after: { type: "string", description: "Message snowflake cursor (mutually exclusive with before/around)." },
        around: { type: "string", description: "Message snowflake cursor (mutually exclusive with before/after)." },
        maxPages: { type: "integer", minimum: 1, maximum: 20 },
        hydrateReplies: { type: "boolean", description: "Hydrate missing referenced messages in the same channel." },
        replyDepth: { type: "integer", minimum: 1, maximum: 2 },
      },
      required: ["channelId"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_get_message",
    description:
      "Fetch a single message by ID from an allowlisted channel or thread (metadata-only attachments, untrusted envelope).",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
      },
      required: ["channelId", "messageId"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_stage_attachment",
    description:
      "Explicitly download and quarantine a Discord attachment into local 0600 staging storage (requires channel mode read_attachments, enforces CDN allowlist, size cap, and executable magic-byte blocking).",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
        attachmentId: { type: "string" },
        copyToBrowserRefArtifactDir: {
          type: "string",
          description:
            "Optional existing Antigravity artifact directory (must reside within DISCORD_BROWSER_REF_ROOT) to copy staged file into browser_sandbox/references/.",
        },
      },
      required: ["channelId", "messageId", "attachmentId"],
      additionalProperties: false,
    },
  },
];

export const OPT_IN_WRITE_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "discord_post_reply",
    description:
      "Opt-in write tool: post a message, reply, embed, or guarded attachment to an approved channel/thread (mode write_reply). Defaults to dryRun=true (mints confirmToken), allowed_mentions.parse=[], and per-channel spam/duplicate guards.",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        content: { type: "string" },
        replyToMessageId: { type: "string" },
        embeds: { type: "array", maxItems: 10, items: EMBED_ITEM_SCHEMA },
        splitLongMessages: { type: "boolean", description: "Split >2000-char messages cleanly across code fences (default: false)." },
        attachmentPaths: { type: "array", maxItems: 5, items: { type: "string" }, description: "Local paths inside DISCORD_UPLOAD_ROOT." },
        idempotencyKey: { type: "string" },
        allowDuplicate: { type: "boolean" },
        confirmToken: { type: "string", description: "Single-use token returned by a dryRun=true preview (required when dryRun=false)." },
        dryRun: { type: "boolean", description: "Preview without posting (default: true)." },
      },
      required: ["channelId"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_edit_message",
    description:
      "Opt-in write tool: edit one of the bot's own messages in an approved channel/thread (mode write_reply). Defaults to dryRun=true (mints confirmToken).",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
        content: { type: "string", minLength: 1, maxLength: 2000 },
        embeds: { type: "array", maxItems: 10, items: EMBED_ITEM_SCHEMA },
        idempotencyKey: { type: "string" },
        allowDuplicate: { type: "boolean" },
        confirmToken: { type: "string" },
        dryRun: { type: "boolean", description: "Preview without editing (default: true)." },
      },
      required: ["channelId", "messageId"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_add_reaction",
    description:
      "Opt-in write tool: add a reaction emoji to a message in an approved channel/thread (mode write_reply). Defaults to dryRun=true (mints confirmToken).",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
        emoji: { type: "string" },
        idempotencyKey: { type: "string" },
        allowDuplicate: { type: "boolean" },
        confirmToken: { type: "string" },
        dryRun: { type: "boolean", description: "Preview without applying (default: true)." },
      },
      required: ["channelId", "messageId", "emoji"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_create_forum_post",
    description:
      "Opt-in write tool: create a new thread/post inside an approved forum channel (mode write_thread). Defaults to dryRun=true (mints confirmToken) and allowed_mentions.parse=[].",
    inputSchema: {
      type: "object",
      properties: {
        forumChannelId: { type: "string" },
        title: { type: "string", minLength: 1, maxLength: 100 },
        content: { type: "string", minLength: 1, maxLength: 2000 },
        appliedTagIds: { type: "array", items: { type: "string" } },
        embeds: { type: "array", maxItems: 10, items: EMBED_ITEM_SCHEMA },
        attachmentPaths: { type: "array", maxItems: 5, items: { type: "string" } },
        idempotencyKey: { type: "string" },
        allowDuplicate: { type: "boolean" },
        confirmToken: { type: "string" },
        dryRun: { type: "boolean", description: "Preview without creating (default: true)." },
      },
      required: ["forumChannelId", "title", "content"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_create_thread",
    description:
      "Opt-in write tool: create a public thread in an approved text/announcement channel (mode write_thread). Defaults to dryRun=true (mints confirmToken).",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        name: { type: "string", minLength: 1, maxLength: 100 },
        fromMessageId: { type: "string" },
        autoArchiveDuration: { type: "integer", enum: [60, 1440, 4320, 10080] },
        idempotencyKey: { type: "string" },
        allowDuplicate: { type: "boolean" },
        confirmToken: { type: "string" },
        dryRun: { type: "boolean", description: "Preview without creating (default: true)." },
      },
      required: ["channelId", "name"],
      additionalProperties: false,
    },
  },
];
