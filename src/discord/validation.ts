// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { hasAdministratorPermission } from "./permissions.ts";
import {
  DISCORD_CHANNEL_TYPES,
  type ArchivedThreadsResponse,
  type DiscordAttachmentMetadata,
  type DiscordAttachmentRaw,
  type DiscordChannel,
  type DiscordEmbed,
  type DiscordEmbedField,
  type DiscordGuild,
  type DiscordMessage,
  type DiscordMessageReference,
  type DiscordReactionSummary,
  type DiscordThreadMetadata,
  type DiscordUser,
  type RefreshedAttachmentUrl,
} from "./types.ts";

export function extractDmRecipientUserId(channel: DiscordChannel): string | undefined {
  if (channel.type !== DISCORD_CHANNEL_TYPES.DM) return undefined;
  const recipients = channel.recipients;
  if (recipients === undefined || recipients.length === 0) return undefined;
  const nonBot = recipients.find((u) => !u.bot);
  if (nonBot !== undefined) return nonBot.id;
  return recipients.length === 1 ? recipients[0]?.id : undefined;
}

const SNOWFLAKE_RE = /^\d{15,22}$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function assertSnowflake(value: string, label = "snowflake"): string {
  if (!SNOWFLAKE_RE.test(value)) {
    throw new Error(`Invalid Discord ${label}: expected a 15-22 digit numeric snowflake.`);
  }
  return value;
}

export function isValidSnowflake(value: string): boolean {
  return SNOWFLAKE_RE.test(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function asBoolean(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

export function parseAttachmentExpiry(rawUrl: string): {
  readonly expiresAt?: string | undefined;
  readonly host?: string | undefined;
} {
  try {
    const parsed = new URL(rawUrl);
    const exHex = parsed.searchParams.get("ex");
    let expiresAt: string | undefined;
    if (exHex !== null && /^[0-9a-fA-F]{1,16}$/.test(exHex)) {
      const epochSec = Number.parseInt(exHex, 16);
      if (Number.isSafeInteger(epochSec) && epochSec > 0) {
        expiresAt = new Date(epochSec * 1000).toISOString();
      }
    }
    return {
      host: parsed.hostname.toLowerCase(),
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    };
  } catch (error) {
    void error;
    return {};
  }
}

export function parseDiscordUser(raw: unknown): DiscordUser {
  if (!isRecord(raw)) {
    throw new Error("Invalid Discord user payload: expected object.");
  }
  const id = asString(raw["id"]);
  const username = asString(raw["username"]);
  if (id === undefined || username === undefined) {
    throw new Error("Invalid Discord user payload: missing id or username.");
  }
  const globalName = asString(raw["global_name"]);
  const discriminator = asString(raw["discriminator"]);
  return {
    id,
    username,
    bot: asBoolean(raw["bot"]) ?? false,
    ...(globalName !== undefined ? { globalName } : {}),
    ...(discriminator !== undefined ? { discriminator } : {}),
  };
}

export function parseDiscordGuild(raw: unknown): DiscordGuild {
  if (!isRecord(raw)) {
    throw new Error("Invalid Discord guild payload: expected object.");
  }
  const id = asString(raw["id"]);
  const name = asString(raw["name"]);
  if (id === undefined || name === undefined) {
    throw new Error("Invalid Discord guild payload: missing id or name.");
  }
  const permissions = asString(raw["permissions"]);
  const owner = asBoolean(raw["owner"]);
  let hasAdmin = false;
  if (permissions !== undefined && /^\d+$/.test(permissions)) {
    hasAdmin = hasAdministratorPermission(permissions);
  }
  return {
    id,
    name,
    hasAdministratorPermission: hasAdmin,
    ...(permissions !== undefined ? { permissions } : {}),
    ...(owner !== undefined ? { owner } : {}),
  };
}

export function parseDiscordGuilds(raw: unknown): readonly DiscordGuild[] {
  if (!Array.isArray(raw)) {
    throw new Error("Invalid Discord guild list payload: expected array.");
  }
  return raw.map(parseDiscordGuild);
}

function parseThreadMetadata(raw: unknown): DiscordThreadMetadata | undefined {
  if (!isRecord(raw)) return undefined;
  const archived = asBoolean(raw["archived"]) ?? false;
  const autoArchiveDuration = asNumber(raw["auto_archive_duration"]);
  const archiveTimestamp = asString(raw["archive_timestamp"]);
  const locked = asBoolean(raw["locked"]);
  const createTimestamp = asString(raw["create_timestamp"]);
  return {
    archived,
    ...(autoArchiveDuration !== undefined ? { autoArchiveDuration } : {}),
    ...(archiveTimestamp !== undefined ? { archiveTimestamp } : {}),
    ...(locked !== undefined ? { locked } : {}),
    ...(createTimestamp !== undefined ? { createTimestamp } : {}),
  };
}

export function parseDiscordChannel(raw: unknown): DiscordChannel {
  if (!isRecord(raw)) {
    throw new Error("Invalid Discord channel payload: expected object.");
  }
  const id = asString(raw["id"]);
  const type = asNumber(raw["type"]);
  if (id === undefined || type === undefined) {
    throw new Error("Invalid Discord channel payload: missing id or type.");
  }
  const guildId = asString(raw["guild_id"]);
  const name = asString(raw["name"]);
  const topic = asString(raw["topic"]);
  const parentId = asString(raw["parent_id"]);
  const position = asNumber(raw["position"]);
  const messageCount = asNumber(raw["message_count"]);
  const memberCount = asNumber(raw["member_count"]);
  const lastMessageId = asString(raw["last_message_id"]);
  let recipients: DiscordUser[] | undefined;
  if (Array.isArray(raw["recipients"])) {
    const parsedRecipients: DiscordUser[] = [];
    for (const item of raw["recipients"]) {
      if (isRecord(item)) {
        parsedRecipients.push(parseDiscordUser(item));
      }
    }
    recipients = parsedRecipients;
  }
  const threadMetadata = parseThreadMetadata(raw["thread_metadata"]);

  return {
    id,
    type,
    ...(guildId !== undefined ? { guildId } : {}),
    ...(name !== undefined ? { name } : {}),
    ...(topic !== undefined ? { topic } : {}),
    ...(parentId !== undefined ? { parentId } : {}),
    ...(position !== undefined ? { position } : {}),
    ...(messageCount !== undefined ? { messageCount } : {}),
    ...(memberCount !== undefined ? { memberCount } : {}),
    ...(lastMessageId !== undefined ? { lastMessageId } : {}),
    ...(recipients !== undefined ? { recipients } : {}),
    ...(threadMetadata !== undefined ? { threadMetadata } : {}),
  };
}

export function parseDiscordChannels(raw: unknown): readonly DiscordChannel[] {
  if (!Array.isArray(raw)) {
    throw new Error("Invalid Discord channel list payload: expected array.");
  }
  return raw.map(parseDiscordChannel);
}

function parseEmbed(raw: unknown): DiscordEmbed | undefined {
  if (!isRecord(raw)) return undefined;
  const title = asString(raw["title"]);
  const description = asString(raw["description"]);
  const url = asString(raw["url"]);
  const timestamp = asString(raw["timestamp"]);
  const authorObj = isRecord(raw["author"]) ? raw["author"] : undefined;
  const footerObj = isRecord(raw["footer"]) ? raw["footer"] : undefined;
  const authorName = authorObj ? asString(authorObj["name"]) : undefined;
  const footerText = footerObj ? asString(footerObj["text"]) : undefined;
  const fieldsRaw = Array.isArray(raw["fields"]) ? raw["fields"] : [];
  const fields: DiscordEmbedField[] = [];
  for (const f of fieldsRaw) {
    if (!isRecord(f)) continue;
    const fName = asString(f["name"]);
    const fVal = asString(f["value"]);
    if (fName === undefined || fVal === undefined) continue;
    const inline = asBoolean(f["inline"]);
    fields.push({
      name: fName,
      value: fVal,
      ...(inline !== undefined ? { inline } : {}),
    });
  }
  return {
    ...(title !== undefined ? { title } : {}),
    ...(description !== undefined ? { description } : {}),
    ...(url !== undefined ? { url } : {}),
    ...(timestamp !== undefined ? { timestamp } : {}),
    ...(authorName !== undefined ? { authorName } : {}),
    ...(footerText !== undefined ? { footerText } : {}),
    fields,
  };
}

function parseReactions(raw: unknown): readonly DiscordReactionSummary[] {
  if (!Array.isArray(raw)) return [];
  const out: DiscordReactionSummary[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    const count = asNumber(item["count"]);
    const emojiObj = isRecord(item["emoji"]) ? item["emoji"] : undefined;
    const name = emojiObj ? asString(emojiObj["name"]) : undefined;
    const id = emojiObj ? asString(emojiObj["id"]) : undefined;
    if (count === undefined || name === undefined) continue;
    out.push({
      emoji: id !== undefined ? `${name}:${id}` : name,
      count,
    });
  }
  return out;
}

function parseMessageReference(raw: unknown): DiscordMessageReference | undefined {
  if (!isRecord(raw)) return undefined;
  const messageId = asString(raw["message_id"]);
  const channelId = asString(raw["channel_id"]);
  const guildId = asString(raw["guild_id"]);
  if (messageId === undefined && channelId === undefined && guildId === undefined) {
    return undefined;
  }
  return {
    ...(messageId !== undefined ? { messageId } : {}),
    ...(channelId !== undefined ? { channelId } : {}),
    ...(guildId !== undefined ? { guildId } : {}),
  };
}

export function parseDiscordMessage(
  raw: unknown,
  includeRawAttachments = false,
  depth = 0,
): DiscordMessage {
  if (!isRecord(raw)) {
    throw new Error("Invalid Discord message payload: expected object.");
  }
  const id = asString(raw["id"]);
  const channelId = asString(raw["channel_id"]);
  const timestamp = asString(raw["timestamp"]);
  if (id === undefined || channelId === undefined || timestamp === undefined) {
    throw new Error("Invalid Discord message payload: missing id, channel_id, or timestamp.");
  }
  const author = parseDiscordUser(raw["author"]);
  const content = asString(raw["content"]) ?? "";
  const editedTimestamp = asString(raw["edited_timestamp"]);
  const type = asNumber(raw["type"]) ?? 0;
  const pinned = asBoolean(raw["pinned"]) ?? false;

  const embedsRaw = Array.isArray(raw["embeds"]) ? raw["embeds"] : [];
  const embeds: DiscordEmbed[] = [];
  for (const e of embedsRaw) {
    const parsed = parseEmbed(e);
    if (parsed !== undefined) embeds.push(parsed);
  }

  const attachmentsRaw = Array.isArray(raw["attachments"]) ? raw["attachments"] : [];
  const attachments: DiscordAttachmentMetadata[] = [];
  const rawAttachments: DiscordAttachmentRaw[] = [];
  for (const a of attachmentsRaw) {
    if (!isRecord(a)) continue;
    const aId = asString(a["id"]);
    const filename = asString(a["filename"]);
    const size = asNumber(a["size"]);
    const url = asString(a["url"]);
    if (aId === undefined || filename === undefined || size === undefined || url === undefined) {
      continue;
    }
    const contentType = asString(a["content_type"]);
    const width = asNumber(a["width"]);
    const height = asNumber(a["height"]);
    const proxyUrl = asString(a["proxy_url"]);
    const urlInfo = parseAttachmentExpiry(url);

    attachments.push({
      id: aId,
      filename,
      size,
      channelId,
      messageId: id,
      ...(contentType !== undefined ? { contentType } : {}),
      ...(width !== undefined ? { width } : {}),
      ...(height !== undefined ? { height } : {}),
      ...(urlInfo.expiresAt !== undefined ? { expiresAt: urlInfo.expiresAt } : {}),
      ...(urlInfo.host !== undefined ? { host: urlInfo.host } : {}),
    });

    if (includeRawAttachments) {
      rawAttachments.push({
        id: aId,
        filename,
        size,
        url,
        ...(proxyUrl !== undefined ? { proxyUrl } : {}),
        ...(contentType !== undefined ? { contentType } : {}),
        ...(width !== undefined ? { width } : {}),
        ...(height !== undefined ? { height } : {}),
      });
    }
  }

  const reactions = parseReactions(raw["reactions"]);
  const messageReference = parseMessageReference(raw["message_reference"]);
  let referencedMessage: DiscordMessage | undefined;
  if (depth < 2 && isRecord(raw["referenced_message"])) {
    try {
      referencedMessage = parseDiscordMessage(raw["referenced_message"], false, depth + 1);
    } catch (error) {
      void error;
      referencedMessage = undefined;
    }
  }

  return {
    id,
    channelId,
    author,
    content,
    timestamp,
    type,
    pinned,
    embeds,
    attachments,
    reactions,
    ...(includeRawAttachments ? { rawAttachments } : {}),
    ...(editedTimestamp !== undefined ? { editedTimestamp } : {}),
    ...(messageReference !== undefined ? { messageReference } : {}),
    ...(referencedMessage !== undefined ? { referencedMessage } : {}),
  };
}

export function parseDiscordMessages(
  raw: unknown,
  includeRawAttachments = false,
): readonly DiscordMessage[] {
  if (!Array.isArray(raw)) {
    throw new Error("Invalid Discord messages payload: expected array.");
  }
  return raw.map((item) => parseDiscordMessage(item, includeRawAttachments));
}

export function parseActiveThreadsResponse(raw: unknown): readonly DiscordChannel[] {
  if (!isRecord(raw) || !Array.isArray(raw["threads"])) {
    throw new Error("Invalid Discord active threads payload: expected { threads: [] }.");
  }
  return raw["threads"].map(parseDiscordChannel);
}

export function parseArchivedThreadsResponse(raw: unknown): ArchivedThreadsResponse {
  if (!isRecord(raw) || !Array.isArray(raw["threads"])) {
    throw new Error("Invalid Discord archived threads payload: expected { threads: [] }.");
  }
  return {
    threads: raw["threads"].map(parseDiscordChannel),
    hasMore: asBoolean(raw["has_more"]) ?? false,
  };
}

export function parseRefreshedUrlsResponse(raw: unknown): readonly RefreshedAttachmentUrl[] {
  if (!isRecord(raw) || !Array.isArray(raw["refreshed_urls"])) {
    throw new Error("Invalid Discord refresh-urls payload: expected { refreshed_urls: [] }.");
  }
  const out: RefreshedAttachmentUrl[] = [];
  for (const item of raw["refreshed_urls"]) {
    if (!isRecord(item)) continue;
    const original = asString(item["original"]);
    const refreshed = asString(item["refreshed"]);
    if (original !== undefined && refreshed !== undefined) {
      out.push({ original, refreshed });
    }
  }
  return out;
}
