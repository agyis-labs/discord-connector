// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

export interface DiscordUser {
  readonly id: string;
  readonly username: string;
  readonly globalName?: string | undefined;
  readonly discriminator?: string | undefined;
  readonly bot: boolean;
}

export interface DiscordGuild {
  readonly id: string;
  readonly name: string;
  readonly permissions?: string | undefined;
  readonly owner?: boolean | undefined;
  readonly hasAdministratorPermission: boolean;
}

export interface DiscordThreadMetadata {
  readonly archived: boolean;
  readonly autoArchiveDuration?: number | undefined;
  readonly archiveTimestamp?: string | undefined;
  readonly locked?: boolean | undefined;
  readonly createTimestamp?: string | undefined;
}

export interface DiscordChannel {
  readonly id: string;
  readonly type: number;
  readonly guildId?: string | undefined;
  readonly name?: string | undefined;
  readonly topic?: string | undefined;
  readonly parentId?: string | undefined;
  readonly position?: number | undefined;
  readonly messageCount?: number | undefined;
  readonly memberCount?: number | undefined;
  readonly lastMessageId?: string | undefined;
  readonly recipients?: readonly DiscordUser[] | undefined;
  readonly threadMetadata?: DiscordThreadMetadata | undefined;
}

export interface DiscordAttachmentRaw {
  readonly id: string;
  readonly filename: string;
  readonly size: number;
  readonly url: string;
  readonly proxyUrl?: string | undefined;
  readonly contentType?: string | undefined;
  readonly width?: number | undefined;
  readonly height?: number | undefined;
}

export interface DiscordAttachmentMetadata {
  readonly id: string;
  readonly filename: string;
  readonly size: number;
  readonly contentType?: string | undefined;
  readonly width?: number | undefined;
  readonly height?: number | undefined;
  readonly channelId: string;
  readonly messageId: string;
  readonly expiresAt?: string | undefined;
  readonly host?: string | undefined;
}

export interface DiscordEmbedField {
  readonly name: string;
  readonly value: string;
  readonly inline?: boolean | undefined;
}

export interface DiscordEmbed {
  readonly title?: string | undefined;
  readonly description?: string | undefined;
  readonly url?: string | undefined;
  readonly timestamp?: string | undefined;
  readonly authorName?: string | undefined;
  readonly footerText?: string | undefined;
  readonly fields: readonly DiscordEmbedField[];
}

export interface DiscordMessageReference {
  readonly messageId?: string | undefined;
  readonly channelId?: string | undefined;
  readonly guildId?: string | undefined;
}

export interface DiscordReactionSummary {
  readonly emoji: string;
  readonly count: number;
}

export interface DiscordMessage {
  readonly id: string;
  readonly channelId: string;
  readonly author: DiscordUser;
  readonly content: string;
  readonly timestamp: string;
  readonly editedTimestamp?: string | undefined;
  readonly type: number;
  readonly pinned: boolean;
  readonly embeds: readonly DiscordEmbed[];
  readonly attachments: readonly DiscordAttachmentMetadata[];
  readonly rawAttachments?: readonly DiscordAttachmentRaw[] | undefined;
  readonly reactions: readonly DiscordReactionSummary[];
  readonly messageReference?: DiscordMessageReference | undefined;
  readonly referencedMessage?: DiscordMessage | undefined;
}

export interface ArchivedThreadsResponse {
  readonly threads: readonly DiscordChannel[];
  readonly hasMore: boolean;
}

export interface RefreshedAttachmentUrl {
  readonly original: string;
  readonly refreshed: string;
}

export interface UntrustedDiscordEnvelope<T> {
  readonly trust: "untrusted_external_content";
  readonly source: "discord";
  readonly notice: string;
  readonly warnings: readonly string[];
  readonly data: T;
}

export const DISCORD_CHANNEL_TYPES = {
  GUILD_TEXT: 0,
  DM: 1,
  GUILD_VOICE: 2,
  GROUP_DM: 3,
  GUILD_CATEGORY: 4,
  GUILD_ANNOUNCEMENT: 5,
  ANNOUNCEMENT_THREAD: 10,
  PUBLIC_THREAD: 11,
  PRIVATE_THREAD: 12,
  GUILD_STAGE_VOICE: 13,
  GUILD_FORUM: 15,
  GUILD_MEDIA: 16,
} as const;
