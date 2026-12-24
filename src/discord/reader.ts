// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import {
  assertChannelAccess,
  evaluateChannelAccess,
  PolicyError,
  preflightChannelPolicyCheck,
  type ChannelAccessMode,
  type ConnectorPolicy,
} from "../config/policy.ts";
import type { DiscordRestClient } from "./client.ts";
import type { DiscordChannel, DiscordGuild, DiscordMessage } from "./types.ts";
import {
  assertSnowflake,
  extractDmRecipientUserId,
  isValidSnowflake,
  parseActiveThreadsResponse,
  parseArchivedThreadsResponse,
  parseDiscordChannel,
  parseDiscordChannels,
  parseDiscordGuilds,
  parseDiscordMessage,
  parseDiscordMessages,
} from "./validation.ts";

export interface GuildWithPolicySummary extends DiscordGuild {
  readonly policyConfigured: boolean;
  readonly allowlistedChannelCount: number;
}

export interface ChannelWithPolicySummary extends DiscordChannel {
  readonly effectiveMode: ChannelAccessMode;
}

export interface ListChannelsResult {
  readonly guildId: string;
  readonly channels: readonly ChannelWithPolicySummary[];
  readonly hiddenUnlistedCount: number;
}

export interface ListThreadsOptions {
  readonly includeActive?: boolean | undefined;
  readonly includePublicArchived?: boolean | undefined;
  readonly includeJoinedPrivateArchived?: boolean | undefined;
  readonly includeAllPrivateArchived?: boolean | undefined;
  readonly maxPages?: number | undefined;
}

export interface ListThreadsResult {
  readonly channel: DiscordChannel;
  readonly activeThreads: readonly DiscordChannel[];
  readonly publicArchivedThreads: readonly DiscordChannel[];
  readonly privateArchivedThreads: readonly DiscordChannel[];
  readonly warnings: readonly string[];
}

export interface ReadMessagesOptions {
  readonly limit?: number | undefined;
  readonly before?: string | undefined;
  readonly after?: string | undefined;
  readonly around?: string | undefined;
  readonly maxPages?: number | undefined;
  readonly hydrateReplies?: boolean | undefined;
  readonly replyDepth?: number | undefined;
  readonly expectedRecipientUserId?: string | undefined;
}

export interface ReadMessagesResult {
  readonly channel: DiscordChannel;
  readonly messages: readonly DiscordMessage[];
  readonly pagesFetched: number;
  readonly hasMore: boolean;
  readonly nextCursor?: string | undefined;
  readonly warnings: readonly string[];
}

export async function listGuilds(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
): Promise<readonly GuildWithPolicySummary[]> {
  const raw = await client.requestJson({
    method: "GET",
    path: "/users/@me/guilds",
    routeTemplate: "/users/@me/guilds",
  });
  const guilds = parseDiscordGuilds(raw);
  return guilds.map((g) => {
    const entry = policy.guilds[g.id];
    return {
      ...g,
      policyConfigured: entry !== undefined,
      allowlistedChannelCount: entry ? Object.keys(entry.channels).length : 0,
    };
  });
}

export async function listAllowlistedChannels(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  guildId: string,
): Promise<ListChannelsResult> {
  assertSnowflake(guildId, "guild_id");
  const guildPolicy = policy.guilds[guildId];
  if (guildPolicy === undefined || Object.keys(guildPolicy.channels).length === 0) {
    return { guildId, channels: [], hiddenUnlistedCount: 0 };
  }

  const raw = await client.requestJson({
    method: "GET",
    path: `/guilds/${guildId}/channels`,
    routeTemplate: "/guilds/{guild.id}/channels",
    majorParam: guildId,
  });
  const allChannels = parseDiscordChannels(raw);
  const allowed: ChannelWithPolicySummary[] = [];
  let hiddenUnlistedCount = 0;

  for (const ch of allChannels) {
    const decision = evaluateChannelAccess(policy, {
      guildId,
      channelId: ch.id,
      channelType: ch.type,
      parentChannelId: ch.parentId,
      requiredMode: "read",
    });
    if (decision.allowed && decision.effectiveMode !== undefined) {
      allowed.push({ ...ch, effectiveMode: decision.effectiveMode });
    } else {
      hiddenUnlistedCount += 1;
    }
  }

  return { guildId, channels: allowed, hiddenUnlistedCount };
}

export async function getAuthorizedChannel(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  channelId: string,
  requiredMode: ChannelAccessMode = "read",
  runtimeWriteEnabled = false,
  expectedRecipientUserId?: string,
): Promise<DiscordChannel> {
  assertSnowflake(channelId, "channel_id");
  // Short-circuit closed write gates, denied channels, and empty policies BEFORE hitting Discord REST.
  preflightChannelPolicyCheck(policy, {
    channelId,
    requiredMode,
    runtimeWriteEnabled,
  });

  const raw = await client.requestJson({
    method: "GET",
    path: `/channels/${channelId}`,
    routeTemplate: "/channels/{channel.id}",
    majorParam: channelId,
  });
  const channel = parseDiscordChannel(raw);
  const recipientUserId = extractDmRecipientUserId(channel);
  if (expectedRecipientUserId !== undefined && recipientUserId !== expectedRecipientUserId) {
    throw new PolicyError(
      "POLICY_DENIED",
      `DM channel ${channel.id} recipient (${recipientUserId ?? "unknown"}) does not match expected user ${expectedRecipientUserId}.`,
    );
  }
  assertChannelAccess(policy, {
    guildId: channel.guildId,
    channelId: channel.id,
    channelType: channel.type,
    parentChannelId: channel.parentId,
    recipientUserId,
    requiredMode,
    runtimeWriteEnabled,
  });
  return channel;
}

export async function listChannelThreads(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  channelId: string,
  options?: ListThreadsOptions,
): Promise<ListThreadsResult> {
  const channel = await getAuthorizedChannel(client, policy, channelId, "read");
  const maxPages = Math.max(
    1,
    Math.min(options?.maxPages ?? policy.limits.maxPagesPerSync, policy.limits.maxPagesPerSync),
  );
  const includeActive = options?.includeActive ?? true;
  const includePublicArchived = options?.includePublicArchived ?? true;
  const includeJoinedPrivateArchived = options?.includeJoinedPrivateArchived ?? true;
  const includeAllPrivateArchived = options?.includeAllPrivateArchived ?? false;

  const warnings: string[] = [];
  const activeThreads: DiscordChannel[] = [];
  const publicArchivedThreads: DiscordChannel[] = [];
  const privateArchivedThreads: DiscordChannel[] = [];

  const isThreadAllowed = (thread: DiscordChannel): boolean =>
    evaluateChannelAccess(policy, {
      guildId: thread.guildId ?? channel.guildId,
      channelId: thread.id,
      channelType: thread.type,
      parentChannelId: thread.parentId ?? channel.id,
      requiredMode: "read",
    }).allowed;

  if (includeActive && channel.guildId !== undefined) {
    const rawActive = await client.requestJson({
      method: "GET",
      path: `/guilds/${channel.guildId}/threads/active`,
      routeTemplate: "/guilds/{guild.id}/threads/active",
      majorParam: channel.guildId,
    });
    for (const thread of parseActiveThreadsResponse(rawActive)) {
      if (thread.parentId === channel.id && isThreadAllowed(thread)) {
        activeThreads.push(thread);
      }
    }
  }

  if (includePublicArchived) {
    let beforeIso: string | undefined;
    for (let page = 0; page < maxPages; page += 1) {
      const raw = await client.requestJson({
        method: "GET",
        path: `/channels/${channel.id}/threads/archived/public`,
        routeTemplate: "/channels/{channel.id}/threads/archived/public",
        majorParam: channel.id,
        query: {
          limit: 100,
          ...(beforeIso !== undefined ? { before: beforeIso } : {}),
        },
      });
      const parsed = parseArchivedThreadsResponse(raw);
      for (const thread of parsed.threads) {
        if (isThreadAllowed(thread)) {
          publicArchivedThreads.push(thread);
        }
      }
      if (!parsed.hasMore || parsed.threads.length === 0) break;
      const last = parsed.threads[parsed.threads.length - 1];
      const nextBefore = last?.threadMetadata?.archiveTimestamp;
      if (nextBefore === undefined || nextBefore === beforeIso) break;
      beforeIso = nextBefore;
    }
  }

  if (includeAllPrivateArchived || includeJoinedPrivateArchived) {
    const route = includeAllPrivateArchived
      ? `/channels/${channel.id}/threads/archived/private`
      : `/channels/${channel.id}/users/@me/threads/archived/private`;
    const template = includeAllPrivateArchived
      ? "/channels/{channel.id}/threads/archived/private"
      : "/channels/{channel.id}/users/@me/threads/archived/private";
    let beforeCursor: string | undefined;
    try {
      for (let page = 0; page < maxPages; page += 1) {
        const raw = await client.requestJson({
          method: "GET",
          path: route,
          routeTemplate: template,
          majorParam: channel.id,
          query: {
            limit: 100,
            ...(beforeCursor !== undefined ? { before: beforeCursor } : {}),
          },
        });
        const parsed = parseArchivedThreadsResponse(raw);
        for (const thread of parsed.threads) {
          if (isThreadAllowed(thread)) {
            privateArchivedThreads.push(thread);
          }
        }
        if (!parsed.hasMore || parsed.threads.length === 0) break;
        const last = parsed.threads[parsed.threads.length - 1];
        // /users/@me/threads/archived/private paginates by thread snowflake ID; /threads/archived/private uses ISO8601 archive_timestamp.
        const nextBefore = includeAllPrivateArchived
          ? last?.threadMetadata?.archiveTimestamp
          : last?.id;
        if (nextBefore === undefined || nextBefore === beforeCursor) break;
        beforeCursor = nextBefore;
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      warnings.push(`private_archived_threads_unavailable: ${msg}`);
    }
  }

  return {
    channel,
    activeThreads,
    publicArchivedThreads,
    privateArchivedThreads,
    warnings,
  };
}

export async function getMessage(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  channelId: string,
  messageId: string,
  includeRawAttachments = false,
): Promise<{ readonly channel: DiscordChannel; readonly message: DiscordMessage }> {
  assertSnowflake(messageId, "message_id");
  const channel = await getAuthorizedChannel(client, policy, channelId, "read");
  const raw = await client.requestJson({
    method: "GET",
    path: `/channels/${channel.id}/messages/${messageId}`,
    routeTemplate: "/channels/{channel.id}/messages/{message.id}",
    majorParam: channel.id,
  });
  return {
    channel,
    message: parseDiscordMessage(raw, includeRawAttachments),
  };
}

export async function readChannelMessages(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  channelId: string,
  options?: ReadMessagesOptions,
): Promise<ReadMessagesResult> {
  const cursorsPresent = [options?.before, options?.after, options?.around].filter(
    (v) => v !== undefined,
  );
  if (cursorsPresent.length > 1) {
    throw new Error("Discord pagination cursors 'before', 'after', and 'around' are mutually exclusive.");
  }
  if (options?.before !== undefined) assertSnowflake(options.before, "before");
  if (options?.after !== undefined) assertSnowflake(options.after, "after");
  if (options?.around !== undefined) assertSnowflake(options.around, "around");

  const channel = await getAuthorizedChannel(
    client,
    policy,
    channelId,
    "read",
    false,
    options?.expectedRecipientUserId,
  );
  const targetLimit = Math.max(
    1,
    Math.min(options?.limit ?? 50, policy.limits.maxMessagesPerCall),
  );
  const maxPages = Math.max(
    1,
    Math.min(options?.maxPages ?? policy.limits.maxPagesPerSync, policy.limits.maxPagesPerSync),
  );

  const collected: DiscordMessage[] = [];
  let pagesFetched = 0;
  let hasMore = false;
  let cursorBefore = options?.before;
  let cursorAfter = options?.after;
  const cursorAround = options?.around;

  while (collected.length < targetLimit && pagesFetched < maxPages) {
    const remaining = targetLimit - collected.length;
    const pageLimit = Math.min(100, remaining);

    const raw = await client.requestJson({
      method: "GET",
      path: `/channels/${channel.id}/messages`,
      routeTemplate: "/channels/{channel.id}/messages",
      majorParam: channel.id,
      query: {
        limit: pageLimit,
        ...(cursorBefore !== undefined ? { before: cursorBefore } : {}),
        ...(cursorAfter !== undefined ? { after: cursorAfter } : {}),
        ...(cursorAround !== undefined ? { around: cursorAround } : {}),
      },
    });
    pagesFetched += 1;
    const page = parseDiscordMessages(raw, false);
    if (page.length === 0) {
      hasMore = false;
      break;
    }
    collected.push(...page);

    if (cursorAround !== undefined || page.length < pageLimit) {
      hasMore = false;
      break;
    }

    let minId = page[0]!.id;
    let maxId = page[0]!.id;
    for (const m of page) {
      if (BigInt(m.id) < BigInt(minId)) minId = m.id;
      if (BigInt(m.id) > BigInt(maxId)) maxId = m.id;
    }

    if (cursorAfter !== undefined) {
      cursorAfter = maxId;
    } else {
      cursorBefore = minId;
    }
    hasMore = collected.length >= targetLimit || pagesFetched >= maxPages;
  }

  let finalMessages: readonly DiscordMessage[] = collected;
  const warnings: string[] = [];

  if (options?.hydrateReplies === true && collected.length > 0) {
    const maxDepth = Math.max(1, Math.min(options.replyDepth ?? 1, 2));
    const byId = new Map<string, DiscordMessage>();
    for (const m of collected) byId.set(m.id, m);

    const maxHydrations = 25;
    let hydratedCount = 0;

    const hydrate = async (msg: DiscordMessage, depth: number): Promise<DiscordMessage> => {
      if (depth <= 0 || msg.referencedMessage !== undefined || hydratedCount >= maxHydrations) {
        return msg;
      }
      const refId = msg.messageReference?.messageId;
      const refChannelId = msg.messageReference?.channelId ?? msg.channelId;
      if (refId === undefined || !isValidSnowflake(refId) || refChannelId !== msg.channelId) {
        return msg;
      }
      const existing = byId.get(refId);
      if (existing !== undefined) {
        return { ...msg, referencedMessage: existing };
      }
      hydratedCount += 1;
      try {
        const rawRef = await client.requestJson({
          method: "GET",
          path: `/channels/${channel.id}/messages/${refId}`,
          routeTemplate: "/channels/{channel.id}/messages/{message.id}",
          majorParam: channel.id,
        });
        const parsedRef = parseDiscordMessage(rawRef, false);
        byId.set(parsedRef.id, parsedRef);
        const deepRef = await hydrate(parsedRef, depth - 1);
        return { ...msg, referencedMessage: deepRef };
      } catch (error) {
        void error;
        return msg;
      }
    };

    const hydrated: DiscordMessage[] = [];
    for (const msg of collected) {
      hydrated.push(await hydrate(msg, maxDepth));
    }
    finalMessages = hydrated;
  }

  const normalUserMessages = finalMessages.filter((m) => m.type === 0 || m.type === 19);
  if (
    normalUserMessages.length >= 2 &&
    normalUserMessages.every(
      (m) => m.content.trim() === "" && m.embeds.length === 0 && m.attachments.length === 0,
    )
  ) {
    warnings.push(
      "possible_missing_message_content_intent: All fetched messages have empty content/embeds/attachments. Enable 'Message Content Intent' under Bot -> Privileged Gateway Intents in the Discord Developer Portal.",
    );
  }

  const nextCursor = hasMore ? (cursorAfter ?? cursorBefore) : undefined;
  return {
    channel,
    messages: finalMessages,
    pagesFetched,
    hasMore,
    ...(nextCursor !== undefined ? { nextCursor } : {}),
    warnings,
  };
}
