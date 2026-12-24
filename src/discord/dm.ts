// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import {
  assertDmUserAccess,
  listApprovedDmUsers,
  PolicyError,
  type ApprovedDmUserRecord,
  type ConnectorPolicy,
  type DmAccessMode,
  type DmOptInPolicy,
} from "../config/policy.ts";
import type { DiscordRestClient } from "./client.ts";
import type { DmInboxState, DmInboxStatus } from "./dm-inbox.ts";
import {
  readChannelMessages,
  type ReadMessagesOptions,
  type ReadMessagesResult,
} from "./reader.ts";
import { DISCORD_CHANNEL_TYPES, type DiscordChannel, type DiscordMessage } from "./types.ts";
import { assertSnowflake, extractDmRecipientUserId, parseDiscordChannel } from "./validation.ts";
import { postReply, type PostReplyRequest, type PostReplyResult } from "./writer.ts";

export interface DmSummaryEntry extends ApprovedDmUserRecord {
  readonly resolvedChannelId?: string | undefined;
  readonly recipientUsername?: string | undefined;
  readonly recipientGlobalName?: string | undefined;
  readonly lastMessageId?: string | undefined;
  readonly lastMessageAt?: string | undefined;
  readonly unreadCount?: number | undefined;
  readonly inboxStatus?: DmInboxStatus | undefined;
  readonly latestMessage?: DiscordMessage | undefined;
}

export interface ListApprovedDmsOptions {
  readonly writeOnly?: boolean | undefined;
  readonly unreadOnly?: boolean | undefined;
  readonly resolveChannels?: boolean | undefined;
  readonly includeLatestMessage?: boolean | undefined;
  readonly maxUsers?: number | undefined;
  readonly inboxState?: DmInboxState | undefined;
}

export interface ListApprovedDmsResult {
  readonly enabled: boolean;
  readonly optInMode: DmOptInPolicy;
  readonly defaultApprovedMode: DmAccessMode;
  readonly totalApprovedCount: number;
  readonly dms: readonly DmSummaryEntry[];
  readonly warnings: readonly string[];
}

export interface QueryDmMessagesOptions {
  readonly userId?: string | undefined;
  readonly contains?: string | undefined;
  readonly fromUserOnly?: boolean | undefined;
  readonly unreadOnly?: boolean | undefined;
  readonly since?: string | undefined;
  readonly limitPerUser?: number | undefined;
  readonly maxUsers?: number | undefined;
  readonly maxResults?: number | undefined;
  readonly inboxState?: DmInboxState | undefined;
}

export interface DmQueryMatch {
  readonly userId: string;
  readonly userLabel?: string | undefined;
  readonly channelId: string;
  readonly message: DiscordMessage;
}

export interface QueryDmMessagesResult {
  readonly usersQueried: number;
  readonly totalMatches: number;
  readonly truncated: boolean;
  readonly matches: readonly DmQueryMatch[];
  readonly warnings: readonly string[];
}

export interface ReplyToDmRequest extends Omit<PostReplyRequest, "channelId" | "expectedRecipientUserId"> {
  readonly userId: string;
}

export interface ReplyToDmResult extends PostReplyResult {
  readonly recipientUserId: string;
}

export async function openDmChannel(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  userId: string,
  requiredMode: DmAccessMode = "read",
  runtimeWriteEnabled = false,
): Promise<DiscordChannel> {
  assertSnowflake(userId, "user_id");
  // Fail closed BEFORE hitting Discord REST POST /users/@me/channels.
  assertDmUserAccess(policy, {
    userId,
    requiredMode,
    runtimeWriteEnabled,
  });

  const raw = await client.requestJson({
    method: "POST",
    path: "/users/@me/channels",
    routeTemplate: "/users/@me/channels",
    body: { recipient_id: userId },
  });
  const channel = parseDiscordChannel(raw);
  if (channel.type !== DISCORD_CHANNEL_TYPES.DM) {
    throw new PolicyError(
      "POLICY_DENIED",
      `Expected DM channel (type 1) from /users/@me/channels, received type ${channel.type}.`,
    );
  }
  const actualRecipient = extractDmRecipientUserId(channel);
  if (actualRecipient !== undefined && actualRecipient !== userId) {
    throw new PolicyError(
      "POLICY_DENIED",
      `Discord returned DM channel ${channel.id} for unexpected recipient ${actualRecipient} (expected ${userId}).`,
    );
  }
  // Enforce pinned channelId consistency if configured in policy.dms.users[userId].channelId.
  assertDmUserAccess(policy, {
    userId,
    channelId: channel.id,
    requiredMode,
    runtimeWriteEnabled,
  });
  return channel;
}

async function resolveDmChannelIdForUser(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  userId: string,
  requiredMode: DmAccessMode,
  runtimeWriteEnabled: boolean,
): Promise<string> {
  assertSnowflake(userId, "user_id");
  assertDmUserAccess(policy, {
    userId,
    requiredMode,
    runtimeWriteEnabled,
  });
  const entry = policy.dms.users[userId];
  if (entry?.channelId !== undefined) {
    return entry.channelId;
  }
  const channel = await openDmChannel(client, policy, userId, requiredMode, runtimeWriteEnabled);
  return channel.id;
}

export async function listApprovedDms(
  client: DiscordRestClient | undefined,
  policy: ConnectorPolicy,
  options?: ListApprovedDmsOptions,
): Promise<ListApprovedDmsResult> {
  const warnings: string[] = [];
  const allApproved = listApprovedDmUsers(policy.dms, options?.writeOnly ?? false);

  if (!policy.dms.enabled) {
    warnings.push("dms_disabled_in_policy: Run 'agyis-dc policy set-dm --enable' to enable DM access.");
    return {
      enabled: false,
      optInMode: policy.dms.optInMode,
      defaultApprovedMode: policy.dms.defaultApprovedMode,
      totalApprovedCount: allApproved.length,
      dms: [],
      warnings,
    };
  }

  const inboxEntries = options?.inboxState?.entries;
  const filteredApproved =
    options?.unreadOnly === true
      ? allApproved.filter((record) => (inboxEntries?.[record.userId]?.unreadCount ?? 0) > 0)
      : allApproved;

  const shouldResolve = options?.resolveChannels === true || options?.includeLatestMessage === true;
  if (shouldResolve && client === undefined) {
    throw new Error("Discord REST client is required when resolveChannels or includeLatestMessage is true.");
  }
  const maxUsers = shouldResolve
    ? Math.max(1, Math.min(options?.maxUsers ?? 20, 50))
    : filteredApproved.length;
  const targetUsers = filteredApproved.slice(0, maxUsers);
  if (filteredApproved.length > targetUsers.length) {
    warnings.push(
      `dm_list_truncated: Showing ${targetUsers.length} of ${filteredApproved.length} approved DM users (maxUsers=${maxUsers}).`,
    );
  }

  const out: DmSummaryEntry[] = [];
  for (const record of targetUsers) {
    const inboxEntry = inboxEntries?.[record.userId];
    const inboxMeta = {
      ...(inboxEntry?.username !== undefined ? { recipientUsername: inboxEntry.username } : {}),
      ...(inboxEntry?.globalName !== undefined ? { recipientGlobalName: inboxEntry.globalName } : {}),
      ...(inboxEntry?.lastMessageId !== undefined ? { lastMessageId: inboxEntry.lastMessageId } : {}),
      ...(inboxEntry?.lastMessageAt !== undefined ? { lastMessageAt: inboxEntry.lastMessageAt } : {}),
      ...(inboxEntry !== undefined ? { unreadCount: inboxEntry.unreadCount, inboxStatus: inboxEntry.status } : {}),
    };

    if (!shouldResolve || client === undefined) {
      const resolvedChannelId = record.channelId ?? inboxEntry?.channelId;
      out.push({
        ...record,
        ...inboxMeta,
        ...(resolvedChannelId !== undefined ? { resolvedChannelId } : {}),
      });
      continue;
    }

    try {
      const dmChannel = await openDmChannel(client, policy, record.userId, "read", false);
      const recipient = dmChannel.recipients?.find((u) => u.id === record.userId) ?? dmChannel.recipients?.[0];
      let latestMessage: DiscordMessage | undefined;

      if (options?.includeLatestMessage === true) {
        const readRes = await readChannelMessages(client, policy, dmChannel.id, {
          limit: 1,
          maxPages: 1,
          expectedRecipientUserId: record.userId,
        });
        latestMessage = readRes.messages[0];
      }

      out.push({
        ...record,
        ...inboxMeta,
        resolvedChannelId: dmChannel.id,
        ...(recipient?.username !== undefined ? { recipientUsername: recipient.username } : {}),
        ...(recipient?.globalName !== undefined ? { recipientGlobalName: recipient.globalName } : {}),
        ...(dmChannel.lastMessageId !== undefined ? { lastMessageId: dmChannel.lastMessageId } : {}),
        ...(latestMessage !== undefined ? { latestMessage } : {}),
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      warnings.push(`dm_user_${record.userId}_unavailable: ${msg}`);
      const resolvedChannelId = record.channelId ?? inboxEntry?.channelId;
      out.push({
        ...record,
        ...inboxMeta,
        ...(resolvedChannelId !== undefined ? { resolvedChannelId } : {}),
      });
    }
  }

  return {
    enabled: true,
    optInMode: policy.dms.optInMode,
    defaultApprovedMode: policy.dms.defaultApprovedMode,
    totalApprovedCount: allApproved.length,
    dms: out,
    warnings,
  };
}

export async function readDmMessages(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  userId: string,
  options?: Omit<ReadMessagesOptions, "expectedRecipientUserId">,
): Promise<ReadMessagesResult & { readonly recipientUserId: string }> {
  const channelId = await resolveDmChannelIdForUser(client, policy, userId, "read", false);
  const res = await readChannelMessages(client, policy, channelId, {
    ...options,
    expectedRecipientUserId: userId,
  });
  return {
    ...res,
    recipientUserId: userId,
  };
}

function messageMatchesSubstring(msg: DiscordMessage, needleLower: string): boolean {
  if (msg.content.toLowerCase().includes(needleLower)) return true;
  for (const embed of msg.embeds) {
    if (embed.title !== undefined && embed.title.toLowerCase().includes(needleLower)) return true;
    if (embed.description !== undefined && embed.description.toLowerCase().includes(needleLower)) return true;
  }
  return false;
}

export async function queryDmMessages(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  options?: QueryDmMessagesOptions,
): Promise<QueryDmMessagesResult> {
  if (!policy.dms.enabled) {
    throw new PolicyError(
      "POLICY_DENIED",
      "DM access denied: policy.json dms.enabled is false (fail-closed default).",
    );
  }

  let sinceMs: number | undefined;
  if (options?.since !== undefined) {
    const parsed = Date.parse(options.since);
    if (!Number.isFinite(parsed)) {
      throw new Error(`Invalid 'since' timestamp: "${options.since}". Expected ISO8601 date/time.`);
    }
    sinceMs = parsed;
  }

  const containsNeedle =
    options?.contains !== undefined && options.contains.trim().length > 0
      ? options.contains.trim().toLowerCase()
      : undefined;
  const fromUserOnly = options?.fromUserOnly ?? false;
  const limitPerUser = Math.max(
    1,
    Math.min(options?.limitPerUser ?? 25, Math.min(100, policy.limits.maxMessagesPerCall)),
  );
  const maxUsers = Math.max(1, Math.min(options?.maxUsers ?? 10, 25));
  const maxResults = Math.max(1, Math.min(options?.maxResults ?? 50, 200));

  let targets: readonly ApprovedDmUserRecord[];
  const warnings: string[] = [];

  if (options?.userId !== undefined) {
    assertSnowflake(options.userId, "user_id");
    assertDmUserAccess(policy, { userId: options.userId, requiredMode: "read" });
    const entry = policy.dms.users[options.userId]!;
    targets = [
      {
        userId: options.userId,
        mode: entry.mode,
        ...(entry.channelId !== undefined ? { channelId: entry.channelId } : {}),
        ...(entry.label !== undefined ? { label: entry.label } : {}),
        ...(entry.note !== undefined ? { note: entry.note } : {}),
        ...(entry.optedInAt !== undefined ? { optedInAt: entry.optedInAt } : {}),
      },
    ];
  } else {
    const allApproved = listApprovedDmUsers(policy.dms, false);
    const filtered =
      options?.unreadOnly === true
        ? allApproved.filter((u) => (options.inboxState?.entries[u.userId]?.unreadCount ?? 0) > 0)
        : allApproved;
    targets = filtered.slice(0, maxUsers);
    if (filtered.length > targets.length) {
      warnings.push(
        `dm_query_users_capped: Queried first ${targets.length} of ${filtered.length} approved DM users (maxUsers=${maxUsers}).`,
      );
    }
  }

  const matches: DmQueryMatch[] = [];
  let usersQueried = 0;

  for (const target of targets) {
    try {
      const readRes = await readDmMessages(client, policy, target.userId, {
        limit: limitPerUser,
        maxPages: 1,
      });
      usersQueried += 1;
      for (const msg of readRes.messages) {
        if (fromUserOnly && msg.author.id !== target.userId) continue;
        if (sinceMs !== undefined) {
          const msgMs = Date.parse(msg.timestamp);
          if (!Number.isFinite(msgMs) || msgMs < sinceMs) continue;
        }
        if (containsNeedle !== undefined && !messageMatchesSubstring(msg, containsNeedle)) {
          continue;
        }
        matches.push({
          userId: target.userId,
          ...(target.label !== undefined ? { userLabel: target.label } : {}),
          channelId: readRes.channel.id,
          message: msg,
        });
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      warnings.push(`dm_user_${target.userId}_query_failed: ${msg}`);
    }
  }

  matches.sort((a, b) => {
    const diff = BigInt(b.message.id) - BigInt(a.message.id);
    if (diff > 0n) return 1;
    if (diff < 0n) return -1;
    return 0;
  });

  const truncated = matches.length > maxResults;
  const sliced = truncated ? matches.slice(0, maxResults) : matches;

  return {
    usersQueried,
    totalMatches: matches.length,
    truncated,
    matches: sliced,
    warnings,
  };
}

export async function replyToDm(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  req: ReplyToDmRequest,
): Promise<ReplyToDmResult> {
  const channelId = await resolveDmChannelIdForUser(
    client,
    policy,
    req.userId,
    "write_reply",
    req.runtimeWriteEnabled,
  );

  const res = await postReply(client, policy, {
    ...req,
    channelId,
    expectedRecipientUserId: req.userId,
  });

  return {
    ...res,
    recipientUserId: req.userId,
  };
}
