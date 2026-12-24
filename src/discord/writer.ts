// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import type { ConnectorPolicy } from "../config/policy.ts";
import type { DiscordRestClient } from "./client.ts";
import { getAuthorizedChannel } from "./reader.ts";
import { DISCORD_CHANNEL_TYPES, type DiscordChannel, type DiscordMessage } from "./types.ts";
import { assertSnowflake, parseDiscordChannel, parseDiscordMessage } from "./validation.ts";
import {
  assertNoOutboundSecrets,
  chunkDiscordMessage,
  prepareOutboundAttachments,
  sha256Hex,
  validateOutboundEmbeds,
  type DiscordApiEmbedPayload,
  type OutboundEmbedInput,
  type OutboundWriteGuard,
} from "./write-guards.ts";

const NON_POSTABLE_CHANNEL_TYPES: ReadonlySet<number> = new Set([
  DISCORD_CHANNEL_TYPES.GUILD_CATEGORY,
  DISCORD_CHANNEL_TYPES.GUILD_FORUM,
  DISCORD_CHANNEL_TYPES.GUILD_MEDIA,
]);

export interface WriteExecutionOptions {
  readonly dryRun?: boolean | undefined;
  readonly runtimeWriteEnabled: boolean;
  readonly writeGuard?: OutboundWriteGuard | undefined;
  readonly allowDuplicate?: boolean | undefined;
  readonly idempotencyKey?: string | undefined;
  readonly beforeLiveSend?: ((info: {
    readonly channelId: string;
    readonly guildId?: string | undefined;
    readonly payloadHash: string;
  }) => void) | undefined;
}

export interface PostReplyRequest extends WriteExecutionOptions {
  readonly channelId: string;
  readonly expectedRecipientUserId?: string | undefined;
  readonly content?: string | undefined;
  readonly replyToMessageId?: string | undefined;
  readonly embeds?: readonly OutboundEmbedInput[] | undefined;
  readonly splitLongMessages?: boolean | undefined;
  readonly attachmentPaths?: readonly string[] | undefined;
  readonly allowedUploadRootDir?: string | undefined;
  readonly requireUploadRoot?: boolean | undefined;
}

export interface PostReplyResult {
  readonly dryRun: boolean;
  readonly channelId: string;
  readonly guildId?: string | undefined;
  readonly payloadHash: string;
  readonly preview: {
    readonly content: string;
    readonly chunks: readonly string[];
    readonly replyToMessageId?: string | undefined;
    readonly embeds: readonly DiscordApiEmbedPayload[];
    readonly attachments: readonly { readonly filename: string; readonly sizeBytes: number; readonly sha256: string }[];
    readonly allowedMentions: { readonly parse: readonly [] };
  };
  readonly message?: DiscordMessage | undefined;
  readonly messages?: readonly DiscordMessage[] | undefined;
}

export interface EditMessageRequest extends WriteExecutionOptions {
  readonly channelId: string;
  readonly messageId: string;
  readonly content?: string | undefined;
  readonly embeds?: readonly OutboundEmbedInput[] | undefined;
}

export interface EditMessageResult {
  readonly dryRun: boolean;
  readonly channelId: string;
  readonly guildId?: string | undefined;
  readonly messageId: string;
  readonly payloadHash: string;
  readonly preview: {
    readonly content?: string | undefined;
    readonly embeds?: readonly DiscordApiEmbedPayload[] | undefined;
    readonly allowedMentions: { readonly parse: readonly [] };
  };
  readonly message?: DiscordMessage | undefined;
}

export interface AddReactionRequest extends WriteExecutionOptions {
  readonly channelId: string;
  readonly messageId: string;
  readonly emoji: string;
}

export interface AddReactionResult {
  readonly dryRun: boolean;
  readonly channelId: string;
  readonly guildId?: string | undefined;
  readonly messageId: string;
  readonly emoji: string;
  readonly payloadHash: string;
  readonly applied: boolean;
}

export interface CreateForumPostRequest extends WriteExecutionOptions {
  readonly forumChannelId: string;
  readonly title: string;
  readonly content: string;
  readonly appliedTagIds?: readonly string[] | undefined;
  readonly embeds?: readonly OutboundEmbedInput[] | undefined;
  readonly attachmentPaths?: readonly string[] | undefined;
  readonly allowedUploadRootDir?: string | undefined;
  readonly requireUploadRoot?: boolean | undefined;
}

export interface CreateForumPostResult {
  readonly dryRun: boolean;
  readonly forumChannelId: string;
  readonly guildId?: string | undefined;
  readonly payloadHash: string;
  readonly preview: {
    readonly name: string;
    readonly content: string;
    readonly appliedTags: readonly string[];
    readonly embeds: readonly DiscordApiEmbedPayload[];
    readonly attachments: readonly { readonly filename: string; readonly sizeBytes: number; readonly sha256: string }[];
    readonly allowedMentions: { readonly parse: readonly [] };
  };
  readonly thread?: DiscordChannel | undefined;
}

export interface CreateThreadRequest extends WriteExecutionOptions {
  readonly channelId: string;
  readonly name: string;
  readonly fromMessageId?: string | undefined;
  readonly autoArchiveDuration?: 60 | 1440 | 4320 | 10080 | undefined;
}

export interface CreateThreadResult {
  readonly dryRun: boolean;
  readonly channelId: string;
  readonly guildId?: string | undefined;
  readonly payloadHash: string;
  readonly preview: {
    readonly name: string;
    readonly fromMessageId?: string | undefined;
    readonly autoArchiveDuration?: number | undefined;
  };
  readonly thread?: DiscordChannel | undefined;
}

export class PartialChunkPostError extends Error {
  readonly sentMessageIds: readonly string[];
  constructor(sentMessageIds: readonly string[], cause: unknown) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    super(
      `Chunked post partially succeeded (sent message IDs: ${sentMessageIds.join(", ")}) before failing: ${detail}`,
    );
    this.name = "PartialChunkPostError";
    this.sentMessageIds = sentMessageIds;
  }
}

function validateSingleMessageContent(content: string): string {
  const trimmed = content.trim();
  if (trimmed.length === 0) {
    throw new Error("Discord message content must be non-empty.");
  }
  if (trimmed.length > 2000) {
    throw new Error(
      `Discord message content exceeds 2000-character limit (${trimmed.length} chars). Enable splitLongMessages / --split to chunk safely.`,
    );
  }
  assertNoOutboundSecrets(trimmed, "message content");
  return trimmed;
}

export async function postReply(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: PostReplyRequest,
): Promise<PostReplyResult> {
  const embeds = validateOutboundEmbeds(req.embeds);
  const preparedFiles = prepareOutboundAttachments(req.attachmentPaths, {
    maxUploadBytes: policy.limits.maxUploadBytes,
    allowedUploadRootDir: req.allowedUploadRootDir,
    requireUploadRoot: req.requireUploadRoot,
  });

  const rawContent = (req.content ?? "").trim();
  let chunks: readonly string[] = [];
  if (rawContent.length > 0) {
    assertNoOutboundSecrets(rawContent, "message content");
    if (req.splitLongMessages === true) {
      chunks = chunkDiscordMessage(rawContent, policy.limits.maxMessageChunks, 2000);
    } else {
      chunks = [validateSingleMessageContent(rawContent)];
    }
  } else if (embeds.length === 0 && preparedFiles.length === 0) {
    throw new Error("Discord message must include non-empty content, at least one embed, or an attachment.");
  } else {
    chunks = [""];
  }

  if (req.replyToMessageId !== undefined) {
    assertSnowflake(req.replyToMessageId, "reply_to_message_id");
  }

  const channel = await getAuthorizedChannel(
    client,
    policy,
    req.channelId,
    "write_reply",
    req.runtimeWriteEnabled,
    req.expectedRecipientUserId,
  );
  if (NON_POSTABLE_CHANNEL_TYPES.has(channel.type)) {
    throw new Error(
      `Channel ${channel.id} is type ${channel.type} (category/forum/media) and cannot accept direct messages. Use createForumPost for forums.`,
    );
  }

  const attachmentMeta = preparedFiles.map((f) => ({
    filename: f.filename,
    sizeBytes: f.sizeBytes,
    sha256: f.sha256,
  }));
  const preview = {
    content: chunks[0] ?? "",
    chunks,
    ...(req.replyToMessageId !== undefined ? { replyToMessageId: req.replyToMessageId } : {}),
    embeds,
    attachments: attachmentMeta,
    allowedMentions: { parse: [] as const },
  };
  const payloadHash = sha256Hex(JSON.stringify({ channelId: channel.id, preview }));

  const dryRun = req.dryRun ?? true;
  if (dryRun) {
    return {
      dryRun: true,
      channelId: channel.id,
      ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
      payloadHash,
      preview,
    };
  }

  req.beforeLiveSend?.({ channelId: channel.id, guildId: channel.guildId, payloadHash });
  req.writeGuard?.assertWriteAllowed(channel.id, "post_reply", payloadHash, policy.limits, {
    slotCount: chunks.length,
    allowDuplicate: req.allowDuplicate,
    idempotencyKey: req.idempotencyKey,
  });

  const sentMessages: DiscordMessage[] = [];
  try {
    for (let i = 0; i < chunks.length; i += 1) {
      const chunkText = chunks[i] ?? "";
      const isFirst = i === 0;
      const isLast = i === chunks.length - 1;
      const refId = isFirst ? req.replyToMessageId : sentMessages[sentMessages.length - 1]?.id;

      const body: Record<string, unknown> = {
        allowed_mentions: { parse: [] },
        ...(chunkText.length > 0 ? { content: chunkText } : {}),
        ...(refId !== undefined ? { message_reference: { message_id: refId } } : {}),
        ...(isLast && embeds.length > 0 ? { embeds } : {}),
      };

      const raw = await client.requestJson({
        method: "POST",
        path: `/channels/${channel.id}/messages`,
        routeTemplate: "/channels/{channel.id}/messages",
        majorParam: channel.id,
        body,
        ...(isLast && preparedFiles.length > 0 ? { files: preparedFiles } : {}),
      });
      sentMessages.push(parseDiscordMessage(raw, false));
    }
  } catch (error) {
    if (sentMessages.length > 0) {
      req.writeGuard?.recordOutboundWrite(channel.id, "post_reply", payloadHash, {
        slotCount: sentMessages.length,
        idempotencyKey: req.idempotencyKey,
      });
      throw new PartialChunkPostError(
        sentMessages.map((m) => m.id),
        error,
      );
    }
    throw error;
  }

  req.writeGuard?.recordOutboundWrite(channel.id, "post_reply", payloadHash, {
    slotCount: sentMessages.length,
    idempotencyKey: req.idempotencyKey,
  });

  return {
    dryRun: false,
    channelId: channel.id,
    ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
    payloadHash,
    preview,
    message: sentMessages[0],
    messages: sentMessages,
  };
}

export async function editMessage(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: EditMessageRequest,
): Promise<EditMessageResult> {
  assertSnowflake(req.messageId, "message_id");
  const hasContent = req.content !== undefined;
  const hasEmbeds = req.embeds !== undefined;
  if (!hasContent && !hasEmbeds) {
    throw new Error("editMessage requires at least content or embeds to update.");
  }

  const content = hasContent ? validateSingleMessageContent(req.content!) : undefined;
  const embeds = hasEmbeds ? validateOutboundEmbeds(req.embeds) : undefined;

  const channel = await getAuthorizedChannel(
    client,
    policy,
    req.channelId,
    "write_reply",
    req.runtimeWriteEnabled,
  );

  const preview = {
    ...(content !== undefined ? { content } : {}),
    ...(embeds !== undefined ? { embeds } : {}),
    allowedMentions: { parse: [] as const },
  };
  const payloadHash = sha256Hex(
    JSON.stringify({ channelId: channel.id, messageId: req.messageId, preview }),
  );

  const dryRun = req.dryRun ?? true;
  if (dryRun) {
    return {
      dryRun: true,
      channelId: channel.id,
      ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
      messageId: req.messageId,
      payloadHash,
      preview,
    };
  }

  req.beforeLiveSend?.({ channelId: channel.id, guildId: channel.guildId, payloadHash });
  req.writeGuard?.assertWriteAllowed(channel.id, "edit_message", payloadHash, policy.limits, {
    allowDuplicate: req.allowDuplicate,
    idempotencyKey: req.idempotencyKey,
  });

  const raw = await client.requestJson({
    method: "PATCH",
    path: `/channels/${channel.id}/messages/${req.messageId}`,
    routeTemplate: "/channels/{channel.id}/messages/{message.id}",
    majorParam: channel.id,
    body: {
      allowed_mentions: { parse: [] },
      ...(content !== undefined ? { content } : {}),
      ...(embeds !== undefined ? { embeds } : {}),
    },
  });

  req.writeGuard?.recordOutboundWrite(channel.id, "edit_message", payloadHash, {
    idempotencyKey: req.idempotencyKey,
  });

  return {
    dryRun: false,
    channelId: channel.id,
    ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
    messageId: req.messageId,
    payloadHash,
    preview,
    message: parseDiscordMessage(raw, false),
  };
}

export async function addReaction(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: AddReactionRequest,
): Promise<AddReactionResult> {
  assertSnowflake(req.messageId, "message_id");
  const emoji = req.emoji.trim();
  if (
    emoji.length === 0 ||
    emoji.length > 64 ||
    /\s/.test(emoji) ||
    emoji === "." ||
    emoji === ".." ||
    emoji.includes("/") ||
    emoji.includes("\\")
  ) {
    throw new Error("Invalid Discord emoji: expected a Unicode emoji or custom name:id.");
  }
  assertNoOutboundSecrets(emoji, "emoji");

  const channel = await getAuthorizedChannel(
    client,
    policy,
    req.channelId,
    "write_reply",
    req.runtimeWriteEnabled,
  );
  const payloadHash = sha256Hex(
    JSON.stringify({ channelId: channel.id, messageId: req.messageId, emoji }),
  );
  const dryRun = req.dryRun ?? true;
  if (dryRun) {
    return {
      dryRun: true,
      channelId: channel.id,
      ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
      messageId: req.messageId,
      emoji,
      payloadHash,
      applied: false,
    };
  }

  req.beforeLiveSend?.({ channelId: channel.id, guildId: channel.guildId, payloadHash });
  req.writeGuard?.assertWriteAllowed(channel.id, "add_reaction", payloadHash, policy.limits, {
    allowDuplicate: req.allowDuplicate,
    idempotencyKey: req.idempotencyKey,
  });

  const encodedEmoji = encodeURIComponent(emoji);
  await client.requestJson({
    method: "PUT",
    path: `/channels/${channel.id}/messages/${req.messageId}/reactions/${encodedEmoji}/@me`,
    routeTemplate: "/channels/{channel.id}/messages/{message.id}/reactions/{emoji}/@me",
    majorParam: channel.id,
  });

  req.writeGuard?.recordOutboundWrite(channel.id, "add_reaction", payloadHash, {
    idempotencyKey: req.idempotencyKey,
  });

  return {
    dryRun: false,
    channelId: channel.id,
    ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
    messageId: req.messageId,
    emoji,
    payloadHash,
    applied: true,
  };
}

export async function createForumPost(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: CreateForumPostRequest,
): Promise<CreateForumPostResult> {
  const title = req.title.trim();
  if (title.length === 0 || title.length > 100) {
    throw new Error("Forum post title must be between 1 and 100 characters.");
  }
  assertNoOutboundSecrets(title, "forum post title");
  const content = validateSingleMessageContent(req.content);
  const embeds = validateOutboundEmbeds(req.embeds);
  const preparedFiles = prepareOutboundAttachments(req.attachmentPaths, {
    maxUploadBytes: policy.limits.maxUploadBytes,
    allowedUploadRootDir: req.allowedUploadRootDir,
    requireUploadRoot: req.requireUploadRoot,
  });
  const appliedTags = (req.appliedTagIds ?? []).map((id) => assertSnowflake(id, "tag_id"));

  const channel = await getAuthorizedChannel(
    client,
    policy,
    req.forumChannelId,
    "write_thread",
    req.runtimeWriteEnabled,
  );
  if (
    channel.type !== DISCORD_CHANNEL_TYPES.GUILD_FORUM &&
    channel.type !== DISCORD_CHANNEL_TYPES.GUILD_MEDIA
  ) {
    throw new Error(
      `Channel ${channel.id} is type ${channel.type}, not a GUILD_FORUM (15) or GUILD_MEDIA (16) channel.`,
    );
  }

  const attachmentMeta = preparedFiles.map((f) => ({
    filename: f.filename,
    sizeBytes: f.sizeBytes,
    sha256: f.sha256,
  }));
  const preview = {
    name: title,
    content,
    appliedTags,
    embeds,
    attachments: attachmentMeta,
    allowedMentions: { parse: [] as const },
  };
  const payloadHash = sha256Hex(JSON.stringify({ forumChannelId: channel.id, preview }));

  const dryRun = req.dryRun ?? true;
  if (dryRun) {
    return {
      dryRun: true,
      forumChannelId: channel.id,
      ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
      payloadHash,
      preview,
    };
  }

  req.beforeLiveSend?.({ channelId: channel.id, guildId: channel.guildId, payloadHash });
  req.writeGuard?.assertWriteAllowed(channel.id, "create_forum_post", payloadHash, policy.limits, {
    allowDuplicate: req.allowDuplicate,
    idempotencyKey: req.idempotencyKey,
  });

  const raw = await client.requestJson({
    method: "POST",
    path: `/channels/${channel.id}/threads`,
    routeTemplate: "/channels/{channel.id}/threads",
    majorParam: channel.id,
    body: {
      name: title,
      ...(appliedTags.length > 0 ? { applied_tags: appliedTags } : {}),
      message: {
        content,
        allowed_mentions: { parse: [] },
        ...(embeds.length > 0 ? { embeds } : {}),
      },
    },
    ...(preparedFiles.length > 0 ? { files: preparedFiles } : {}),
  });

  req.writeGuard?.recordOutboundWrite(channel.id, "create_forum_post", payloadHash, {
    idempotencyKey: req.idempotencyKey,
  });

  return {
    dryRun: false,
    forumChannelId: channel.id,
    ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
    payloadHash,
    preview,
    thread: parseDiscordChannel(raw),
  };
}

export async function createThread(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: CreateThreadRequest,
): Promise<CreateThreadResult> {
  const name = req.name.trim();
  if (name.length === 0 || name.length > 100) {
    throw new Error("Thread name must be between 1 and 100 characters.");
  }
  assertNoOutboundSecrets(name, "thread name");
  if (req.fromMessageId !== undefined) {
    assertSnowflake(req.fromMessageId, "from_message_id");
  }

  const channel = await getAuthorizedChannel(
    client,
    policy,
    req.channelId,
    "write_thread",
    req.runtimeWriteEnabled,
  );
  if (
    channel.type !== DISCORD_CHANNEL_TYPES.GUILD_TEXT &&
    channel.type !== DISCORD_CHANNEL_TYPES.GUILD_ANNOUNCEMENT
  ) {
    throw new Error(
      `Channel ${channel.id} is type ${channel.type}; createThread requires GUILD_TEXT (0) or GUILD_ANNOUNCEMENT (5). Use createForumPost for forums.`,
    );
  }

  const preview = {
    name,
    ...(req.fromMessageId !== undefined ? { fromMessageId: req.fromMessageId } : {}),
    ...(req.autoArchiveDuration !== undefined ? { autoArchiveDuration: req.autoArchiveDuration } : {}),
  };
  const payloadHash = sha256Hex(JSON.stringify({ channelId: channel.id, preview }));

  const dryRun = req.dryRun ?? true;
  if (dryRun) {
    return {
      dryRun: true,
      channelId: channel.id,
      ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
      payloadHash,
      preview,
    };
  }

  req.beforeLiveSend?.({ channelId: channel.id, guildId: channel.guildId, payloadHash });
  req.writeGuard?.assertWriteAllowed(channel.id, "create_thread", payloadHash, policy.limits, {
    allowDuplicate: req.allowDuplicate,
    idempotencyKey: req.idempotencyKey,
  });

  const isFromMessage = req.fromMessageId !== undefined;
  const raw = await client.requestJson({
    method: "POST",
    path: isFromMessage
      ? `/channels/${channel.id}/messages/${req.fromMessageId}/threads`
      : `/channels/${channel.id}/threads`,
    routeTemplate: isFromMessage
      ? "/channels/{channel.id}/messages/{message.id}/threads"
      : "/channels/{channel.id}/threads",
    majorParam: channel.id,
    body: {
      name,
      ...(req.autoArchiveDuration !== undefined
        ? { auto_archive_duration: req.autoArchiveDuration }
        : {}),
      ...(!isFromMessage ? { type: DISCORD_CHANNEL_TYPES.PUBLIC_THREAD } : {}),
    },
  });

  req.writeGuard?.recordOutboundWrite(channel.id, "create_thread", payloadHash, {
    idempotencyKey: req.idempotencyKey,
  });

  return {
    dryRun: false,
    channelId: channel.id,
    ...(channel.guildId !== undefined ? { guildId: channel.guildId } : {}),
    payloadHash,
    preview,
    thread: parseDiscordChannel(raw),
  };
}
