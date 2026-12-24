// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import type { ConnectorPolicy } from "../config/policy.ts";
import { stageAttachment } from "../discord/attachments.ts";
import type { DiscordRestClient, FetchLike } from "../discord/client.ts";
import {
  getMessage,
  listAllowlistedChannels,
  listChannelThreads,
  listGuilds,
  readChannelMessages,
} from "../discord/reader.ts";
import { isRecord } from "../discord/validation.ts";
import { addReaction, createForumPost, postReply } from "../discord/writer.ts";
import { redactDeep, wrapUntrustedDiscordContent } from "../security/redaction.ts";

export interface McpToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

export interface PolicySnapshot {
  readonly policy: ConnectorPolicy;
  readonly exists: boolean;
}

export interface McpRuntimeContext {
  readonly policy?: ConnectorPolicy | undefined;
  readonly policyExists?: boolean | undefined;
  readonly getPolicy?: (() => PolicySnapshot) | undefined;
  readonly stagingDir: string;
  readonly allowedBrowserRefRootDir?: string | undefined;
  readonly runtimeWriteEnabled: boolean;
  readonly tokenSource: string;
  readonly getClient: () => DiscordRestClient;
  readonly cdnFetchImpl?: FetchLike | undefined;
}

const READ_ONLY_TOOLS: readonly McpToolDefinition[] = [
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

const OPT_IN_WRITE_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "discord_post_reply",
    description:
      "Opt-in write tool: post a message or reply in an allowlisted channel/thread (mode write_reply). Defaults to dryRun=true and allowed_mentions.parse=[].",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        content: { type: "string", minLength: 1, maxLength: 2000 },
        replyToMessageId: { type: "string" },
        dryRun: { type: "boolean", description: "Preview without posting (default: true)." },
      },
      required: ["channelId", "content"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_add_reaction",
    description:
      "Opt-in write tool: add a reaction emoji to a message in an allowlisted channel/thread (mode write_reply). Defaults to dryRun=true.",
    inputSchema: {
      type: "object",
      properties: {
        channelId: { type: "string" },
        messageId: { type: "string" },
        emoji: { type: "string" },
        dryRun: { type: "boolean", description: "Preview without applying (default: true)." },
      },
      required: ["channelId", "messageId", "emoji"],
      additionalProperties: false,
    },
  },
  {
    name: "discord_create_forum_post",
    description:
      "Opt-in write tool: create a new thread/post inside an allowlisted forum channel (mode write_thread). Defaults to dryRun=true and allowed_mentions.parse=[].",
    inputSchema: {
      type: "object",
      properties: {
        forumChannelId: { type: "string" },
        title: { type: "string", minLength: 1, maxLength: 100 },
        content: { type: "string", minLength: 1, maxLength: 2000 },
        appliedTagIds: { type: "array", items: { type: "string" } },
        dryRun: { type: "boolean", description: "Preview without creating (default: true)." },
      },
      required: ["forumChannelId", "title", "content"],
      additionalProperties: false,
    },
  },
];

export function resolveCurrentPolicy(ctx: Pick<McpRuntimeContext, "policy" | "policyExists" | "getPolicy">): PolicySnapshot {
  if (ctx.getPolicy !== undefined) {
    return ctx.getPolicy();
  }
  if (ctx.policy === undefined) {
    throw new Error("MCP runtime context missing policy provider.");
  }
  return { policy: ctx.policy, exists: ctx.policyExists ?? true };
}

export function isWriteProfileActive(
  ctx: Pick<McpRuntimeContext, "policy" | "policyExists" | "getPolicy" | "runtimeWriteEnabled">,
): boolean {
  return resolveCurrentPolicy(ctx).policy.allowWrite && ctx.runtimeWriteEnabled;
}

export function getRegisteredMcpTools(
  ctx: Pick<McpRuntimeContext, "policy" | "policyExists" | "getPolicy" | "runtimeWriteEnabled">,
): readonly McpToolDefinition[] {
  return isWriteProfileActive(ctx)
    ? [...READ_ONLY_TOOLS, ...OPT_IN_WRITE_TOOLS]
    : READ_ONLY_TOOLS;
}

function reqString(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(`Missing or invalid string parameter "${key}".`);
  }
  return val.trim();
}

function optString(args: Record<string, unknown>, key: string): string | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "string") {
    throw new Error(`Parameter "${key}" must be a string.`);
  }
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function optBoolean(args: Record<string, unknown>, key: string): boolean | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "boolean") {
    throw new Error(`Parameter "${key}" must be a boolean.`);
  }
  return val;
}

function optInt(
  args: Record<string, unknown>,
  key: string,
  min = 1,
  max = 2000,
): number | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "number" || !Number.isInteger(val) || val < min || val > max) {
    throw new Error(`Parameter "${key}" must be an integer between ${min} and ${max}.`);
  }
  return val;
}

function optStringArray(args: Record<string, unknown>, key: string): readonly string[] | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (!Array.isArray(val) || !val.every((item) => typeof item === "string")) {
    throw new Error(`Parameter "${key}" must be an array of strings.`);
  }
  return val;
}

export async function invokeMcpTool(
  name: string,
  rawArgs: unknown,
  ctx: McpRuntimeContext,
): Promise<unknown> {
  const { policy, exists: policyExists } = resolveCurrentPolicy(ctx);
  const registered = getRegisteredMcpTools({
    policy,
    policyExists,
    runtimeWriteEnabled: ctx.runtimeWriteEnabled,
  });
  if (!registered.some((t) => t.name === name)) {
    throw new Error(
      `Tool "${name}" is not enabled in the current MCP profile (write tools require both policy.allowWrite=true and --enable-write / DISCORD_CONNECTOR_ALLOW_WRITE=1).`,
    );
  }
  if (rawArgs !== undefined && !isRecord(rawArgs)) {
    throw new Error("MCP tool arguments must be a JSON object.");
  }
  const args = rawArgs ?? {};

  switch (name) {
    case "discord_status": {
      const verifyAuth = optBoolean(args, "verifyAuth") ?? false;
      let botUser = undefined;
      let rateLimits = undefined;
      if (verifyAuth) {
        const client = ctx.getClient();
        botUser = await client.verifyBotIdentity();
        rateLimits = client.getRateLimitSnapshot();
      }
      return redactDeep({
        readOnlyProfile: !(policy.allowWrite && ctx.runtimeWriteEnabled),
        writeGates: {
          policyAllowWrite: policy.allowWrite,
          runtimeWriteEnabled: ctx.runtimeWriteEnabled,
        },
        policyExists,
        configuredGuildCount: Object.keys(policy.guilds).length,
        tokenSource: ctx.tokenSource,
        ...(botUser !== undefined ? { botUser } : {}),
        ...(rateLimits !== undefined ? { rateLimits } : {}),
      });
    }

    case "discord_list_guilds": {
      const guilds = await listGuilds(ctx.getClient(), policy);
      const warnings = guilds
        .filter((g) => g.hasAdministratorPermission)
        .map((g) => `guild_${g.id}_has_administrator_permission`);
      return wrapUntrustedDiscordContent({ guilds }, warnings);
    }

    case "discord_list_channels": {
      const guildId = reqString(args, "guildId");
      const result = await listAllowlistedChannels(ctx.getClient(), policy, guildId);
      return wrapUntrustedDiscordContent(result);
    }

    case "discord_list_threads": {
      const channelId = reqString(args, "channelId");
      const result = await listChannelThreads(ctx.getClient(), policy, channelId, {
        includeActive: optBoolean(args, "includeActive"),
        includePublicArchived: optBoolean(args, "includePublicArchived"),
        includeJoinedPrivateArchived: optBoolean(args, "includeJoinedPrivateArchived"),
        includeAllPrivateArchived: optBoolean(args, "includeAllPrivateArchived"),
        maxPages: optInt(args, "maxPages", 1, 50),
      });
      return wrapUntrustedDiscordContent(result, result.warnings);
    }

    case "discord_read_messages": {
      const channelId = reqString(args, "channelId");
      const result = await readChannelMessages(ctx.getClient(), policy, channelId, {
        limit: optInt(args, "limit", 1, 200),
        before: optString(args, "before"),
        after: optString(args, "after"),
        around: optString(args, "around"),
        maxPages: optInt(args, "maxPages", 1, 20),
        hydrateReplies: optBoolean(args, "hydrateReplies"),
        replyDepth: optInt(args, "replyDepth", 1, 2),
      });
      return wrapUntrustedDiscordContent(result, result.warnings);
    }

    case "discord_get_message": {
      const channelId = reqString(args, "channelId");
      const messageId = reqString(args, "messageId");
      const result = await getMessage(ctx.getClient(), policy, channelId, messageId, false);
      return wrapUntrustedDiscordContent(result);
    }

    case "discord_stage_attachment": {
      const channelId = reqString(args, "channelId");
      const messageId = reqString(args, "messageId");
      const attachmentId = reqString(args, "attachmentId");
      const copyDir = optString(args, "copyToBrowserRefArtifactDir");
      if (copyDir !== undefined && ctx.allowedBrowserRefRootDir === undefined) {
        throw new Error(
          "copyToBrowserRefArtifactDir via MCP requires DISCORD_BROWSER_REF_ROOT to be configured on the server.",
        );
      }
      const receipt = await stageAttachment(ctx.getClient(), policy, {
        channelId,
        messageId,
        attachmentId,
        stagingDir: ctx.stagingDir,
        copyToBrowserRefArtifactDir: copyDir,
        allowedBrowserRefRootDir: ctx.allowedBrowserRefRootDir,
        fetchImpl: ctx.cdnFetchImpl,
      });
      return wrapUntrustedDiscordContent(receipt, receipt.warnings);
    }

    case "discord_post_reply": {
      return redactDeep(
        await postReply(ctx.getClient(), policy, {
          channelId: reqString(args, "channelId"),
          content: reqString(args, "content"),
          replyToMessageId: optString(args, "replyToMessageId"),
          dryRun: optBoolean(args, "dryRun") ?? true,
          runtimeWriteEnabled: ctx.runtimeWriteEnabled,
        }),
      );
    }

    case "discord_add_reaction": {
      return redactDeep(
        await addReaction(ctx.getClient(), policy, {
          channelId: reqString(args, "channelId"),
          messageId: reqString(args, "messageId"),
          emoji: reqString(args, "emoji"),
          dryRun: optBoolean(args, "dryRun") ?? true,
          runtimeWriteEnabled: ctx.runtimeWriteEnabled,
        }),
      );
    }

    case "discord_create_forum_post": {
      return redactDeep(
        await createForumPost(ctx.getClient(), policy, {
          forumChannelId: reqString(args, "forumChannelId"),
          title: reqString(args, "title"),
          content: reqString(args, "content"),
          appliedTagIds: optStringArray(args, "appliedTagIds"),
          dryRun: optBoolean(args, "dryRun") ?? true,
          runtimeWriteEnabled: ctx.runtimeWriteEnabled,
        }),
      );
    }

    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}
