// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import {
  assertDmUserAccess,
  listApprovedDmUsers,
  PolicyError,
  type ConnectorPolicy,
} from "../config/policy.ts";
import { stageAttachment } from "../discord/attachments.ts";
import type { DiscordRestClient, FetchLike } from "../discord/client.ts";
import {
  listDmInboxEntries,
  loadDmInbox,
  type DmInboxStatus,
} from "../discord/dm-inbox.ts";
import { markDmConversationRead } from "../discord/dm-optin.ts";
import {
  listApprovedDms,
  queryDmMessages,
  readDmMessages,
  replyToDm,
} from "../discord/dm.ts";
import {
  getMessage,
  listAllowlistedChannels,
  listChannelThreads,
  listGuilds,
  readChannelMessages,
} from "../discord/reader.ts";
import { isRecord } from "../discord/validation.ts";
import {
  OutboundWriteGuard,
  WriteGuardError,
  type OutboundEmbedField,
  type OutboundEmbedInput,
} from "../discord/write-guards.ts";
import {
  addReaction,
  createForumPost,
  createThread,
  editMessage,
  PartialChunkPostError,
  postReply,
} from "../discord/writer.ts";
import { formatSafeError, redactDeep, wrapUntrustedDiscordContent } from "../security/redaction.ts";
import { appendAuditRecord, assertAuditLogPathSafe } from "../telemetry/audit.ts";
import {
  OPT_IN_WRITE_TOOLS,
  READ_ONLY_TOOLS,
  type McpToolDefinition,
} from "./schemas.ts";

export type { McpToolDefinition };

export interface PolicySnapshot {
  readonly policy: ConnectorPolicy;
  readonly exists: boolean;
}

export interface McpRuntimeContext {
  readonly policy?: ConnectorPolicy | undefined;
  readonly policyExists?: boolean | undefined;
  readonly getPolicy?: (() => PolicySnapshot) | undefined;
  readonly stagingDir: string;
  readonly dmInboxPath?: string | undefined;
  readonly allowedBrowserRefRootDir?: string | undefined;
  readonly allowedUploadRootDir?: string | undefined;
  readonly writeAuditLogPath?: string | undefined;
  readonly writeGuard?: OutboundWriteGuard | undefined;
  readonly runtimeWriteEnabled: boolean;
  readonly tokenSource: string;
  readonly getClient: () => DiscordRestClient;
  readonly cdnFetchImpl?: FetchLike | undefined;
}

export function resolveCurrentPolicy(
  ctx: Pick<McpRuntimeContext, "policy" | "policyExists" | "getPolicy">,
): PolicySnapshot {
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

function optInt(args: Record<string, unknown>, key: string, min = 1, max = 2000): number | undefined {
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

function optEmbeds(args: Record<string, unknown>, key: string): readonly OutboundEmbedInput[] | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (!Array.isArray(val)) {
    throw new Error(`Parameter "${key}" must be an array of embed objects.`);
  }
  const out: OutboundEmbedInput[] = [];
  for (const item of val) {
    if (!isRecord(item)) {
      throw new Error(`Each item in "${key}" must be an embed object.`);
    }
    const fieldsRaw = item["fields"];
    let fields: OutboundEmbedField[] | undefined;
    if (fieldsRaw !== undefined) {
      if (!Array.isArray(fieldsRaw)) {
        throw new Error("Embed fields must be an array.");
      }
      fields = [];
      for (const f of fieldsRaw) {
        if (!isRecord(f) || typeof f["name"] !== "string" || typeof f["value"] !== "string") {
          throw new Error("Each embed field requires string name and value.");
        }
        const inline = f["inline"] !== undefined ? optBoolean(f, "inline") : undefined;
        fields.push({
          name: f["name"],
          value: f["value"],
          ...(inline !== undefined ? { inline } : {}),
        });
      }
    }
    const title = optString(item, "title");
    const description = optString(item, "description");
    const url = optString(item, "url");
    const color = optInt(item, "color", 0, 0xffffff);
    const footerText = optString(item, "footerText");
    const timestamp = optString(item, "timestamp");
    out.push({
      ...(title !== undefined ? { title } : {}),
      ...(description !== undefined ? { description } : {}),
      ...(url !== undefined ? { url } : {}),
      ...(color !== undefined ? { color } : {}),
      ...(footerText !== undefined ? { footerText } : {}),
      ...(timestamp !== undefined ? { timestamp } : {}),
      ...(fields !== undefined ? { fields } : {}),
    });
  }
  return out;
}

function recordWriteAuditBestEffort(
  ctx: McpRuntimeContext,
  entry: {
    readonly action: string;
    readonly guildId?: string | undefined;
    readonly channelId?: string | undefined;
    readonly messageId?: string | undefined;
    readonly dryRun: boolean;
    readonly outcome: "ok" | "denied" | "error";
    readonly contentLength?: number | undefined;
    readonly payloadSha256Prefix?: string | undefined;
    readonly detail?: string | undefined;
  },
): void {
  if (ctx.writeAuditLogPath === undefined) return;
  try {
    appendAuditRecord(ctx.writeAuditLogPath, entry);
  } catch (auditErr) {
    // Never mask primary tool errors or turn an already-delivered Discord POST into a failure.
    process.stderr.write(`Warning: failed to append write audit record: ${formatSafeError(auditErr)}\n`);
  }
}

async function runGuardedMcpWrite<
  T extends {
    readonly payloadHash: string;
    readonly guildId?: string | undefined;
    readonly channelId?: string | undefined;
  },
>(params: {
  readonly toolName: string;
  readonly channelId?: string | undefined;
  readonly dryRun: boolean;
  readonly confirmToken: string | undefined;
  readonly contentLength?: number | undefined;
  readonly policy: ConnectorPolicy;
  readonly ctx: McpRuntimeContext;
  readonly execute: (beforeLiveSend?: (info: {
    readonly channelId: string;
    readonly guildId?: string | undefined;
    readonly payloadHash: string;
  }) => void) => Promise<T>;
  readonly extractMessageId?: (res: T) => string | undefined;
}): Promise<unknown> {
  const { toolName, channelId, dryRun, confirmToken, policy, ctx } = params;
  const guard = ctx.writeGuard;

  if (ctx.writeAuditLogPath !== undefined) {
    assertAuditLogPathSafe(ctx.writeAuditLogPath);
  }

  try {
    if (dryRun) {
      const preview = await params.execute(undefined);
      const effectiveChannelId = preview.channelId ?? channelId ?? "";
      const minted =
        policy.limits.requireDryRunConfirmation && guard !== undefined
          ? guard.mintConfirmToken(toolName, effectiveChannelId, preview.payloadHash)
          : undefined;
      recordWriteAuditBestEffort(ctx, {
        action: toolName,
        guildId: preview.guildId,
        ...(effectiveChannelId.length > 0 ? { channelId: effectiveChannelId } : {}),
        dryRun: true,
        outcome: "ok",
        contentLength: params.contentLength,
        payloadSha256Prefix: preview.payloadHash.slice(0, 12),
      });
      return redactDeep({
        ...preview,
        ...(minted !== undefined ? minted : {}),
      });
    }

    // Single-pass prepare + confirmToken verification before live send (eliminates double GET and attachment TOCTOU).
    const beforeLiveSend = (info: {
      readonly channelId: string;
      readonly guildId?: string | undefined;
      readonly payloadHash: string;
    }): void => {
      if (policy.limits.requireDryRunConfirmation) {
        if (guard === undefined) {
          throw new WriteGuardError(
            "WRITE_GUARD_MISSING",
            "MCP server writeGuard not initialized; refusing live write while requireDryRunConfirmation=true.",
          );
        }
        guard.consumeConfirmToken(confirmToken, toolName, info.channelId, info.payloadHash);
      }
    };

    const live = await params.execute(beforeLiveSend);
    const effectiveChannelId = live.channelId ?? channelId;
    recordWriteAuditBestEffort(ctx, {
      action: toolName,
      guildId: live.guildId,
      ...(effectiveChannelId !== undefined ? { channelId: effectiveChannelId } : {}),
      messageId: params.extractMessageId?.(live),
      dryRun: false,
      outcome: "ok",
      contentLength: params.contentLength,
      payloadSha256Prefix: live.payloadHash.slice(0, 12),
    });
    return redactDeep(live);
  } catch (error) {
    const msg = formatSafeError(error);
    const isDenied = error instanceof PolicyError || error instanceof WriteGuardError;
    const partialId =
      error instanceof PartialChunkPostError ? error.sentMessageIds.join(",") : undefined;
    recordWriteAuditBestEffort(ctx, {
      action: toolName,
      ...(channelId !== undefined ? { channelId } : {}),
      ...(partialId !== undefined ? { messageId: partialId } : {}),
      dryRun,
      outcome: isDenied ? "denied" : "error",
      contentLength: params.contentLength,
      detail: msg.slice(0, 240),
    });
    throw error;
  }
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
    const isDisabledWriteTool = OPT_IN_WRITE_TOOLS.some((t) => t.name === name);
    if (isDisabledWriteTool) {
      const ch = isRecord(rawArgs)
        ? typeof rawArgs["channelId"] === "string"
          ? rawArgs["channelId"]
          : typeof rawArgs["forumChannelId"] === "string"
            ? rawArgs["forumChannelId"]
            : undefined
        : undefined;
      recordWriteAuditBestEffort(ctx, {
        action: name,
        channelId: ch,
        dryRun: isRecord(rawArgs) && typeof rawArgs["dryRun"] === "boolean" ? rawArgs["dryRun"] : true,
        outcome: "denied",
        detail: "Write tool rejected: disabled in read-only MCP profile.",
      });
    }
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
      const inboxSnap = ctx.dmInboxPath !== undefined ? loadDmInbox(ctx.dmInboxPath) : undefined;
      const pendingDmRequestCount =
        inboxSnap !== undefined
          ? listDmInboxEntries(inboxSnap.state, { status: "pending" }).length
          : 0;
      const unreadDmUserCount =
        inboxSnap !== undefined
          ? listDmInboxEntries(inboxSnap.state, { status: "approved", unreadOnly: true }).length
          : 0;
      return redactDeep({
        readOnlyProfile: !(policy.allowWrite && ctx.runtimeWriteEnabled),
        writeGates: {
          policyAllowWrite: policy.allowWrite,
          runtimeWriteEnabled: ctx.runtimeWriteEnabled,
          requireDryRunConfirmation: policy.limits.requireDryRunConfirmation,
        },
        policyExists,
        configuredGuildCount: Object.keys(policy.guilds).length,
        dmsEnabled: policy.dms.enabled,
        dmOptInMode: policy.dms.optInMode,
        approvedDmUserCount: listApprovedDmUsers(policy.dms).length,
        pendingDmRequestCount,
        unreadDmUserCount,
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

    case "discord_list_dms": {
      const resolveChannels = optBoolean(args, "resolveChannels");
      const includeLatestMessage = optBoolean(args, "includeLatestMessage");
      const client = resolveChannels || includeLatestMessage ? ctx.getClient() : undefined;
      const inboxState = ctx.dmInboxPath !== undefined ? loadDmInbox(ctx.dmInboxPath).state : undefined;
      const result = await listApprovedDms(client, policy, {
        writeOnly: optBoolean(args, "writeOnly"),
        unreadOnly: optBoolean(args, "unreadOnly"),
        resolveChannels,
        includeLatestMessage,
        maxUsers: optInt(args, "maxUsers", 1, 50),
        inboxState,
      });
      return wrapUntrustedDiscordContent(result, result.warnings);
    }

    case "discord_read_dm": {
      const userId = reqString(args, "userId");
      const result = await readDmMessages(ctx.getClient(), policy, userId, {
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

    case "discord_query_dms": {
      const inboxState = ctx.dmInboxPath !== undefined ? loadDmInbox(ctx.dmInboxPath).state : undefined;
      const result = await queryDmMessages(ctx.getClient(), policy, {
        userId: optString(args, "userId"),
        contains: optString(args, "contains"),
        fromUserOnly: optBoolean(args, "fromUserOnly"),
        unreadOnly: optBoolean(args, "unreadOnly"),
        since: optString(args, "since"),
        limitPerUser: optInt(args, "limitPerUser", 1, 100),
        maxUsers: optInt(args, "maxUsers", 1, 25),
        maxResults: optInt(args, "maxResults", 1, 200),
        inboxState,
      });
      return wrapUntrustedDiscordContent(result, result.warnings);
    }

    case "discord_list_dm_requests": {
      const rawStatus = optString(args, "status") ?? "pending";
      if (
        rawStatus !== "pending" &&
        rawStatus !== "approved" &&
        rawStatus !== "rejected" &&
        rawStatus !== "opted_out" &&
        rawStatus !== "all"
      ) {
        throw new Error(
          `Invalid status "${rawStatus}": expected pending | approved | rejected | opted_out | all.`,
        );
      }
      if (ctx.dmInboxPath === undefined) {
        return wrapUntrustedDiscordContent({
          inboxExists: false,
          dmsEnabled: policy.dms.enabled,
          optInMode: policy.dms.optInMode,
          statusFilter: rawStatus,
          count: 0,
          requests: [],
        });
      }
      const { state, exists } = loadDmInbox(ctx.dmInboxPath);
      const statusFilter: DmInboxStatus | undefined = rawStatus === "all" ? undefined : rawStatus;
      const entries = listDmInboxEntries(state, {
        status: statusFilter,
        unreadOnly: optBoolean(args, "unreadOnly"),
      });
      return wrapUntrustedDiscordContent({
        inboxExists: exists,
        dmsEnabled: policy.dms.enabled,
        optInMode: policy.dms.optInMode,
        statusFilter: rawStatus,
        count: entries.length,
        requests: entries,
      });
    }

    case "discord_mark_dm_read": {
      const userId = reqString(args, "userId");
      assertDmUserAccess(policy, { userId, requiredMode: "read" });
      if (ctx.dmInboxPath === undefined) {
        return redactDeep({ userId, updated: false, unreadCount: 0 });
      }
      return redactDeep(markDmConversationRead({ inboxPath: ctx.dmInboxPath, userId }));
    }

    case "discord_post_reply": {
      const channelId = reqString(args, "channelId");
      const content = optString(args, "content");
      const replyToMessageId = optString(args, "replyToMessageId");
      const embeds = optEmbeds(args, "embeds");
      const splitLongMessages = optBoolean(args, "splitLongMessages");
      const attachmentPaths = optStringArray(args, "attachmentPaths");
      const idempotencyKey = optString(args, "idempotencyKey");
      const allowDuplicate = optBoolean(args, "allowDuplicate");
      const confirmToken = optString(args, "confirmToken");
      const dryRun = optBoolean(args, "dryRun") ?? true;

      const baseReq = {
        channelId,
        content,
        replyToMessageId,
        embeds,
        splitLongMessages,
        attachmentPaths,
        allowedUploadRootDir: ctx.allowedUploadRootDir,
        requireUploadRoot: true,
        idempotencyKey,
        allowDuplicate,
        writeGuard: ctx.writeGuard,
        runtimeWriteEnabled: ctx.runtimeWriteEnabled,
      };
      return runGuardedMcpWrite({
        toolName: name,
        channelId,
        dryRun,
        confirmToken,
        contentLength: content?.length ?? 0,
        policy,
        ctx,
        execute: (beforeLiveSend) =>
          postReply(ctx.getClient(), policy, { ...baseReq, dryRun, beforeLiveSend }),
        extractMessageId: (r) => r.message?.id,
      });
    }

    case "discord_edit_message": {
      const channelId = reqString(args, "channelId");
      const messageId = reqString(args, "messageId");
      const content = optString(args, "content");
      const embeds = optEmbeds(args, "embeds");
      const idempotencyKey = optString(args, "idempotencyKey");
      const allowDuplicate = optBoolean(args, "allowDuplicate");
      const confirmToken = optString(args, "confirmToken");
      const dryRun = optBoolean(args, "dryRun") ?? true;

      const baseReq = {
        channelId,
        messageId,
        content,
        embeds,
        idempotencyKey,
        allowDuplicate,
        writeGuard: ctx.writeGuard,
        runtimeWriteEnabled: ctx.runtimeWriteEnabled,
      };
      return runGuardedMcpWrite({
        toolName: name,
        channelId,
        dryRun,
        confirmToken,
        contentLength: content?.length ?? 0,
        policy,
        ctx,
        execute: (beforeLiveSend) =>
          editMessage(ctx.getClient(), policy, { ...baseReq, dryRun, beforeLiveSend }),
        extractMessageId: (r) => r.message?.id ?? r.messageId,
      });
    }

    case "discord_add_reaction": {
      const channelId = reqString(args, "channelId");
      const messageId = reqString(args, "messageId");
      const emoji = reqString(args, "emoji");
      const idempotencyKey = optString(args, "idempotencyKey");
      const allowDuplicate = optBoolean(args, "allowDuplicate");
      const confirmToken = optString(args, "confirmToken");
      const dryRun = optBoolean(args, "dryRun") ?? true;

      const baseReq = {
        channelId,
        messageId,
        emoji,
        idempotencyKey,
        allowDuplicate,
        writeGuard: ctx.writeGuard,
        runtimeWriteEnabled: ctx.runtimeWriteEnabled,
      };
      return runGuardedMcpWrite({
        toolName: name,
        channelId,
        dryRun,
        confirmToken,
        policy,
        ctx,
        execute: (beforeLiveSend) =>
          addReaction(ctx.getClient(), policy, { ...baseReq, dryRun, beforeLiveSend }),
        extractMessageId: (r) => r.messageId,
      });
    }

    case "discord_create_forum_post": {
      const forumChannelId = reqString(args, "forumChannelId");
      const title = reqString(args, "title");
      const content = reqString(args, "content");
      const appliedTagIds = optStringArray(args, "appliedTagIds");
      const embeds = optEmbeds(args, "embeds");
      const attachmentPaths = optStringArray(args, "attachmentPaths");
      const idempotencyKey = optString(args, "idempotencyKey");
      const allowDuplicate = optBoolean(args, "allowDuplicate");
      const confirmToken = optString(args, "confirmToken");
      const dryRun = optBoolean(args, "dryRun") ?? true;

      const baseReq = {
        forumChannelId,
        title,
        content,
        appliedTagIds,
        embeds,
        attachmentPaths,
        allowedUploadRootDir: ctx.allowedUploadRootDir,
        requireUploadRoot: true,
        idempotencyKey,
        allowDuplicate,
        writeGuard: ctx.writeGuard,
        runtimeWriteEnabled: ctx.runtimeWriteEnabled,
      };
      return runGuardedMcpWrite({
        toolName: name,
        channelId: forumChannelId,
        dryRun,
        confirmToken,
        contentLength: content.length,
        policy,
        ctx,
        execute: (beforeLiveSend) =>
          createForumPost(ctx.getClient(), policy, { ...baseReq, dryRun, beforeLiveSend }),
        extractMessageId: (r) => r.thread?.id,
      });
    }

    case "discord_create_thread": {
      const channelId = reqString(args, "channelId");
      const threadName = reqString(args, "name");
      const fromMessageId = optString(args, "fromMessageId");
      const rawArchive = optInt(args, "autoArchiveDuration", 60, 10080);
      let autoArchiveDuration: 60 | 1440 | 4320 | 10080 | undefined;
      if (rawArchive !== undefined) {
        if (
          rawArchive !== 60 &&
          rawArchive !== 1440 &&
          rawArchive !== 4320 &&
          rawArchive !== 10080
        ) {
          throw new Error("autoArchiveDuration must be 60, 1440, 4320, or 10080.");
        }
        autoArchiveDuration = rawArchive;
      }
      const idempotencyKey = optString(args, "idempotencyKey");
      const allowDuplicate = optBoolean(args, "allowDuplicate");
      const confirmToken = optString(args, "confirmToken");
      const dryRun = optBoolean(args, "dryRun") ?? true;

      const baseReq = {
        channelId,
        name: threadName,
        fromMessageId,
        autoArchiveDuration,
        idempotencyKey,
        allowDuplicate,
        writeGuard: ctx.writeGuard,
        runtimeWriteEnabled: ctx.runtimeWriteEnabled,
      };
      return runGuardedMcpWrite({
        toolName: name,
        channelId,
        dryRun,
        confirmToken,
        contentLength: threadName.length,
        policy,
        ctx,
        execute: (beforeLiveSend) =>
          createThread(ctx.getClient(), policy, { ...baseReq, dryRun, beforeLiveSend }),
        extractMessageId: (r) => r.thread?.id,
      });
    }

    case "discord_reply_dm": {
      const userId = reqString(args, "userId");
      const content = optString(args, "content");
      const replyToMessageId = optString(args, "replyToMessageId");
      const embeds = optEmbeds(args, "embeds");
      const splitLongMessages = optBoolean(args, "splitLongMessages");
      const attachmentPaths = optStringArray(args, "attachmentPaths");
      const idempotencyKey = optString(args, "idempotencyKey");
      const allowDuplicate = optBoolean(args, "allowDuplicate");
      const confirmToken = optString(args, "confirmToken");
      const dryRun = optBoolean(args, "dryRun") ?? true;

      const baseReq = {
        userId,
        content,
        replyToMessageId,
        embeds,
        splitLongMessages,
        attachmentPaths,
        allowedUploadRootDir: ctx.allowedUploadRootDir,
        requireUploadRoot: true,
        idempotencyKey,
        allowDuplicate,
        writeGuard: ctx.writeGuard,
        runtimeWriteEnabled: ctx.runtimeWriteEnabled,
      };
      return runGuardedMcpWrite({
        toolName: name,
        dryRun,
        confirmToken,
        contentLength: content?.length ?? 0,
        policy,
        ctx,
        execute: (beforeLiveSend) =>
          replyToDm(ctx.getClient(), policy, { ...baseReq, dryRun, beforeLiveSend }),
        extractMessageId: (r) => r.message?.id,
      });
    }

    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}
