// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import type { ConnectorPolicy } from "../config/policy.ts";
import { redactText } from "../security/redaction.ts";
import type { DiscordRestClient } from "./client.ts";
import { getAuthorizedChannel } from "./reader.ts";
import { DISCORD_CHANNEL_TYPES, type DiscordChannel, type DiscordMessage } from "./types.ts";
import { assertSnowflake, parseDiscordChannel, parseDiscordMessage } from "./validation.ts";

export interface PostReplyRequest {
  readonly channelId: string;
  readonly content: string;
  readonly replyToMessageId?: string | undefined;
  readonly dryRun?: boolean | undefined;
  readonly runtimeWriteEnabled: boolean;
}

export interface PostReplyResult {
  readonly dryRun: boolean;
  readonly channelId: string;
  readonly preview: {
    readonly content: string;
    readonly replyToMessageId?: string | undefined;
    readonly allowedMentions: { readonly parse: readonly [] };
  };
  readonly message?: DiscordMessage | undefined;
}

export interface AddReactionRequest {
  readonly channelId: string;
  readonly messageId: string;
  readonly emoji: string;
  readonly dryRun?: boolean | undefined;
  readonly runtimeWriteEnabled: boolean;
}

export interface AddReactionResult {
  readonly dryRun: boolean;
  readonly channelId: string;
  readonly messageId: string;
  readonly emoji: string;
  readonly applied: boolean;
}

export interface CreateForumPostRequest {
  readonly forumChannelId: string;
  readonly title: string;
  readonly content: string;
  readonly appliedTagIds?: readonly string[] | undefined;
  readonly dryRun?: boolean | undefined;
  readonly runtimeWriteEnabled: boolean;
}

export interface CreateForumPostResult {
  readonly dryRun: boolean;
  readonly forumChannelId: string;
  readonly preview: {
    readonly name: string;
    readonly content: string;
    readonly appliedTags: readonly string[];
    readonly allowedMentions: { readonly parse: readonly [] };
  };
  readonly thread?: DiscordChannel | undefined;
}

function assertNoOutboundSecrets(value: string, fieldLabel: string): void {
  const redacted = redactText(value);
  if (redacted.secretsRedacted > 0) {
    throw new Error(
      `Refusing outbound Discord write: detected potential secret/token pattern in ${fieldLabel}.`,
    );
  }
}

function validateMessageContent(content: string): string {
  const trimmed = content.trim();
  if (trimmed.length === 0) {
    throw new Error("Discord message content must be non-empty.");
  }
  if (trimmed.length > 2000) {
    throw new Error(`Discord message content exceeds 2000-character limit (${trimmed.length} chars).`);
  }
  assertNoOutboundSecrets(trimmed, "message content");
  return trimmed;
}

export async function postReply(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: PostReplyRequest,
): Promise<PostReplyResult> {
  const content = validateMessageContent(req.content);
  if (req.replyToMessageId !== undefined) {
    assertSnowflake(req.replyToMessageId, "reply_to_message_id");
  }
  const channel = await getAuthorizedChannel(
    client,
    policy,
    req.channelId,
    "write_reply",
    req.runtimeWriteEnabled,
  );
  const dryRun = req.dryRun ?? true;
  const preview = {
    content,
    ...(req.replyToMessageId !== undefined ? { replyToMessageId: req.replyToMessageId } : {}),
    allowedMentions: { parse: [] as const },
  };

  if (dryRun) {
    return { dryRun: true, channelId: channel.id, preview };
  }

  const raw = await client.requestJson({
    method: "POST",
    path: `/channels/${channel.id}/messages`,
    routeTemplate: "/channels/{channel.id}/messages",
    majorParam: channel.id,
    body: {
      content,
      allowed_mentions: { parse: [] },
      ...(req.replyToMessageId !== undefined
        ? { message_reference: { message_id: req.replyToMessageId } }
        : {}),
    },
  });
  return {
    dryRun: false,
    channelId: channel.id,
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
  const dryRun = req.dryRun ?? true;
  if (dryRun) {
    return {
      dryRun: true,
      channelId: channel.id,
      messageId: req.messageId,
      emoji,
      applied: false,
    };
  }

  const encodedEmoji = encodeURIComponent(emoji);
  await client.requestJson({
    method: "PUT",
    path: `/channels/${channel.id}/messages/${req.messageId}/reactions/${encodedEmoji}/@me`,
    routeTemplate: "/channels/{channel.id}/messages/{message.id}/reactions/{emoji}/@me",
    majorParam: channel.id,
  });
  return {
    dryRun: false,
    channelId: channel.id,
    messageId: req.messageId,
    emoji,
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
  const content = validateMessageContent(req.content);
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

  const dryRun = req.dryRun ?? true;
  const preview = {
    name: title,
    content,
    appliedTags,
    allowedMentions: { parse: [] as const },
  };
  if (dryRun) {
    return { dryRun: true, forumChannelId: channel.id, preview };
  }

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
      },
    },
  });
  return {
    dryRun: false,
    forumChannelId: channel.id,
    preview,
    thread: parseDiscordChannel(raw),
  };
}
