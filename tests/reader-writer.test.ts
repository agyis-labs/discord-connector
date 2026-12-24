// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";

import { DEFAULT_POLICY, PolicyError, type ConnectorPolicy } from "../src/config/policy.ts";
import { DiscordRestClient, type FetchLike } from "../src/discord/client.ts";
import {
  listAllowlistedChannels,
  listChannelThreads,
  readChannelMessages,
} from "../src/discord/reader.ts";
import { addReaction, createForumPost, postReply } from "../src/discord/writer.ts";

const GUILD_ID = "100000000000000001";
const FORUM_ID = "200000000000000001";
const THREAD_ID = "200000000000000002";
const WRITE_CH_ID = "200000000000000003";
const WRITE_TEXT_CH_ID = "200000000000000004";
const UNLISTED_CH_ID = "200000000000000099";

const POLICY: ConnectorPolicy = {
  ...DEFAULT_POLICY,
  allowWrite: true,
  guilds: {
    [GUILD_ID]: {
      label: "demo",
      channels: {
        [FORUM_ID]: { mode: "read", includeChildThreads: true },
        [WRITE_CH_ID]: { mode: "write_thread", includeChildThreads: true },
        [WRITE_TEXT_CH_ID]: { mode: "write_reply", includeChildThreads: true },
      },
      denyChannels: [],
    },
  },
};

function makeClient(handler: (url: URL, init?: RequestInit) => Response): DiscordRestClient {
  const fetchImpl: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith("/users/@me")) {
      return new Response(JSON.stringify({ id: "999", username: "agyis-bot", bot: true }), {
        status: 200,
      });
    }
    return handler(url, init);
  };
  return new DiscordRestClient({
    token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
    fetchImpl,
    rateLimiterOptions: { sleep: async () => {} },
  });
}

describe("Discord Reader (channels, forums/threads, paginated history, replies)", () => {
  test("hides unlisted channels and lists active + archived forum threads", async () => {
    const client = makeClient((url) => {
      if (url.pathname.endsWith(`/guilds/${GUILD_ID}/channels`)) {
        return new Response(
          JSON.stringify([
            { id: FORUM_ID, type: 15, guild_id: GUILD_ID, name: "support-forum" },
            { id: UNLISTED_CH_ID, type: 0, guild_id: GUILD_ID, name: "secret-staff" },
          ]),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/channels/${FORUM_ID}`)) {
        return new Response(
          JSON.stringify({ id: FORUM_ID, type: 15, guild_id: GUILD_ID, name: "support-forum" }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/guilds/${GUILD_ID}/threads/active`)) {
        return new Response(
          JSON.stringify({
            threads: [{ id: THREAD_ID, type: 11, guild_id: GUILD_ID, parent_id: FORUM_ID, name: "bug-1" }],
          }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/channels/${FORUM_ID}/threads/archived/public`)) {
        return new Response(
          JSON.stringify({
            threads: [
              {
                id: "200000000000000010",
                type: 11,
                guild_id: GUILD_ID,
                parent_id: FORUM_ID,
                name: "old-bug",
                thread_metadata: { archived: true, archive_timestamp: "2026-01-01T00:00:00Z" },
              },
            ],
            has_more: false,
          }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/channels/${FORUM_ID}/users/@me/threads/archived/private`)) {
        return new Response(JSON.stringify({ threads: [], has_more: false }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const channels = await listAllowlistedChannels(client, POLICY, GUILD_ID);
    expect(channels.channels.length).toBe(1);
    expect(channels.channels[0]?.id).toBe(FORUM_ID);
    expect(channels.hiddenUnlistedCount).toBe(1);

    const threads = await listChannelThreads(client, POLICY, FORUM_ID);
    expect(threads.activeThreads.length).toBe(1);
    expect(threads.publicArchivedThreads.length).toBe(1);
  });

  test("paginates messages, hydrates replies, and flags missing Message Content Intent", async () => {
    const client = makeClient((url) => {
      if (url.pathname.endsWith(`/channels/${THREAD_ID}`)) {
        return new Response(
          JSON.stringify({ id: THREAD_ID, type: 11, guild_id: GUILD_ID, parent_id: FORUM_ID }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/channels/${THREAD_ID}/messages/300000000000000000`)) {
        return new Response(
          JSON.stringify({
            id: "300000000000000000",
            channel_id: THREAD_ID,
            author: { id: "1", username: "alice", bot: false },
            content: "root question",
            timestamp: "2026-01-01T00:00:00Z",
            type: 0,
          }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/channels/${THREAD_ID}/messages`)) {
        const before = url.searchParams.get("before");
        if (before === null) {
          return new Response(
            JSON.stringify([
              {
                id: "300000000000000002",
                channel_id: THREAD_ID,
                author: { id: "2", username: "bob", bot: false },
                content: "reply",
                timestamp: "2026-01-01T00:02:00Z",
                type: 19,
                message_reference: { message_id: "300000000000000000", channel_id: THREAD_ID },
              },
            ]),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    await expect(
      readChannelMessages(client, POLICY, THREAD_ID, {
        before: "300000000000000002",
        after: "300000000000000001",
      }),
    ).rejects.toThrow("mutually exclusive");

    const res = await readChannelMessages(client, POLICY, THREAD_ID, {
      limit: 5,
      hydrateReplies: true,
      replyDepth: 1,
    });
    expect(res.messages.length).toBe(1);
    expect(res.messages[0]?.referencedMessage?.content).toBe("root question");

    // Empty-content diagnostic test
    const emptyClient = makeClient((url) => {
      if (url.pathname.endsWith(`/channels/${THREAD_ID}`)) {
        return new Response(
          JSON.stringify({ id: THREAD_ID, type: 11, guild_id: GUILD_ID, parent_id: FORUM_ID }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify([
          { id: "300000000000000010", channel_id: THREAD_ID, author: { id: "1", username: "a", bot: false }, content: "", timestamp: "2026-01-01T00:00:00Z", type: 0 },
          { id: "300000000000000011", channel_id: THREAD_ID, author: { id: "2", username: "b", bot: false }, content: "", timestamp: "2026-01-01T00:01:00Z", type: 0 },
        ]),
        { status: 200 },
      );
    });
    const emptyRes = await readChannelMessages(emptyClient, POLICY, THREAD_ID, { limit: 10 });
    expect(emptyRes.warnings.some((w) => w.includes("possible_missing_message_content_intent"))).toBe(
      true,
    );
  });
});

describe("Triple-gated opt-in Writer", () => {
  test("blocks unauthorized writes, defaults to dryRun, enforces allowed_mentions=[], and blocks outbound secrets", async () => {
    const writes: { method: string; path: string; body?: string | undefined }[] = [];
    const client = makeClient((url, init) => {
      if (url.pathname.endsWith(`/channels/${WRITE_TEXT_CH_ID}`) && (init?.method ?? "GET") === "GET") {
        return new Response(
          JSON.stringify({ id: WRITE_TEXT_CH_ID, type: 0, guild_id: GUILD_ID, name: "text-write" }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith(`/channels/${WRITE_CH_ID}`) && (init?.method ?? "GET") === "GET") {
        return new Response(
          JSON.stringify({ id: WRITE_CH_ID, type: 15, guild_id: GUILD_ID, name: "forum-write" }),
          { status: 200 },
        );
      }
      writes.push({
        method: init?.method ?? "GET",
        path: url.pathname,
        body: typeof init?.body === "string" ? init.body : undefined,
      });
      if (url.pathname.endsWith("/messages")) {
        return new Response(
          JSON.stringify({
            id: "400000000000000001",
            channel_id: WRITE_CH_ID,
            author: { id: "999", username: "agyis-bot", bot: true },
            content: "hello",
            timestamp: "2026-01-01T00:00:00Z",
            type: 0,
          }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith("/threads")) {
        return new Response(
          JSON.stringify({ id: "400000000000000002", type: 11, parent_id: WRITE_CH_ID, name: "New Post" }),
          { status: 200 },
        );
      }
      return new Response(null, { status: 204 });
    });

    // Gate failure when runtimeWriteEnabled=false
    await expect(
      postReply(client, POLICY, {
        channelId: WRITE_TEXT_CH_ID,
        content: "hello",
        runtimeWriteEnabled: false,
      }),
    ).rejects.toThrow(PolicyError);

    // Dry-run default performs zero POSTs
    const dry = await postReply(client, POLICY, {
      channelId: WRITE_TEXT_CH_ID,
      content: "hello",
      runtimeWriteEnabled: true,
    });
    expect(dry.dryRun).toBe(true);
    expect(writes.length).toBe(0);

    // Outbound secret exfiltration blocked
    await expect(
      postReply(client, POLICY, {
        channelId: WRITE_TEXT_CH_ID,
        content: "leak MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
        dryRun: false,
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow("secret/token");

    // Live write sends allowed_mentions: { parse: [] }
    const sent = await postReply(client, POLICY, {
      channelId: WRITE_TEXT_CH_ID,
      content: "hello",
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(sent.dryRun).toBe(false);
    expect(writes[0]?.body).toContain('"allowed_mentions":{"parse":[]}');

    const reacted = await addReaction(client, POLICY, {
      channelId: WRITE_TEXT_CH_ID,
      messageId: "400000000000000001",
      emoji: "✅",
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(reacted.applied).toBe(true);

    const forum = await createForumPost(client, POLICY, {
      forumChannelId: WRITE_CH_ID,
      title: "Status Update",
      content: "All checks green",
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(forum.thread?.id).toBe("400000000000000002");
  });
});
