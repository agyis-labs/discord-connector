// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { runCli } from "../src/cli.ts";
import {
  DEFAULT_DM_POLICY,
  DEFAULT_POLICY,
  loadConnectorPolicy,
  PolicyError,
  type ConnectorPolicy,
} from "../src/config/policy.ts";
import { stageAttachment } from "../src/discord/attachments.ts";
import { DiscordRestClient, type FetchLike } from "../src/discord/client.ts";
import {
  listApprovedDms,
  openDmChannel,
  queryDmMessages,
  readDmMessages,
  replyToDm,
} from "../src/discord/dm.ts";
import { OutboundWriteGuard } from "../src/discord/write-guards.ts";
import { handleMcpRequest } from "../src/mcp/server.ts";
import type { McpRuntimeContext } from "../src/mcp/tools.ts";

const TEST_TOKEN = "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123";
const BOT_ID = "999999999999999999";
const USER_ALICE = "300000000000000001";
const USER_BOB = "300000000000000002";
const USER_STRANGER = "300000000000000099";
const DM_CH_ALICE = "400000000000000001";
const DM_CH_BOB = "400000000000000002";

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeDmPolicy(overrides?: Partial<ConnectorPolicy>): ConnectorPolicy {
  return {
    ...DEFAULT_POLICY,
    allowWrite: true,
    dms: {
      ...DEFAULT_DM_POLICY,
      enabled: true,
      users: {
        [USER_ALICE]: { mode: "write_reply", label: "alice" },
        [USER_BOB]: { mode: "read", label: "bob" },
      },
      denyUsers: [],
    },
    ...overrides,
  };
}

function makeMockDmClient(options?: {
  readonly aliceRecipientOverride?: string;
  readonly onPostMessage?: (channelId: string, body: Record<string, unknown>) => void;
  readonly callCounter?: { count: number };
}): DiscordRestClient {
  const fetchImpl: FetchLike = async (url, init) => {
    if (options?.callCounter !== undefined) {
      options.callCounter.count += 1;
    }
    const u = new URL(url);
    const method = init?.method ?? "GET";

    if (method === "GET" && u.pathname.endsWith("/users/@me")) {
      return jsonRes({ id: BOT_ID, username: "agyis-bot", bot: true });
    }

    if (method === "POST" && u.pathname.endsWith("/users/@me/channels")) {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { recipient_id?: string };
      if (parsed.recipient_id === USER_ALICE) {
        return jsonRes({
          id: DM_CH_ALICE,
          type: 1,
          last_message_id: "500000000000000002",
          recipients: [
            {
              id: options?.aliceRecipientOverride ?? USER_ALICE,
              username: "alice",
              global_name: "Alice",
              bot: false,
            },
          ],
        });
      }
      if (parsed.recipient_id === USER_BOB) {
        return jsonRes({
          id: DM_CH_BOB,
          type: 1,
          last_message_id: "500000000000000003",
          recipients: [{ id: USER_BOB, username: "bob", bot: false }],
        });
      }
      return jsonRes({ message: "Unknown User" }, 404);
    }

    if (method === "GET" && u.pathname.endsWith(`/channels/${DM_CH_ALICE}`)) {
      return jsonRes({
        id: DM_CH_ALICE,
        type: 1,
        last_message_id: "500000000000000002",
        recipients: [
          {
            id: options?.aliceRecipientOverride ?? USER_ALICE,
            username: "alice",
            global_name: "Alice",
            bot: false,
          },
        ],
      });
    }

    if (method === "GET" && u.pathname.endsWith(`/channels/${DM_CH_BOB}`)) {
      return jsonRes({
        id: DM_CH_BOB,
        type: 1,
        last_message_id: "500000000000000003",
        recipients: [{ id: USER_BOB, username: "bob", bot: false }],
      });
    }

    if (method === "GET" && u.pathname.endsWith(`/channels/${DM_CH_ALICE}/messages`)) {
      return jsonRes([
        {
          id: "500000000000000002",
          channel_id: DM_CH_ALICE,
          author: { id: BOT_ID, username: "agyis-bot", bot: true },
          content: "Deploy status: green",
          timestamp: "2026-12-25T02:00:00.000Z",
          type: 0,
        },
        {
          id: "500000000000000001",
          channel_id: DM_CH_ALICE,
          author: { id: USER_ALICE, username: "alice", bot: false },
          content: "Hey agent, please check deploy status",
          timestamp: "2026-12-25T01:00:00.000Z",
          type: 0,
          attachments: [
            {
              id: "600000000000000001",
              filename: "screenshot.png",
              size: 16,
              url: "https://cdn.discordapp.com/attachments/400/600/screenshot.png?ex=7fffffff&is=1&hm=abc",
              content_type: "image/png",
            },
          ],
        },
      ]);
    }

    if (method === "GET" && u.pathname.endsWith(`/channels/${DM_CH_ALICE}/messages/500000000000000001`)) {
      return jsonRes({
        id: "500000000000000001",
        channel_id: DM_CH_ALICE,
        author: { id: USER_ALICE, username: "alice", bot: false },
        content: "Hey agent, please check deploy status",
        timestamp: "2026-12-25T01:00:00.000Z",
        type: 0,
        attachments: [
          {
            id: "600000000000000001",
            filename: "screenshot.png",
            size: 16,
            url: "https://cdn.discordapp.com/attachments/400/600/screenshot.png?ex=7fffffff&is=1&hm=abc",
            content_type: "image/png",
          },
        ],
      });
    }

    if (method === "GET" && u.pathname.endsWith(`/channels/${DM_CH_BOB}/messages`)) {
      return jsonRes([
        {
          id: "500000000000000003",
          channel_id: DM_CH_BOB,
          author: { id: USER_BOB, username: "bob", bot: false },
          content: "Can you inspect the release build?",
          timestamp: "2026-12-25T03:00:00.000Z",
          type: 0,
        },
      ]);
    }

    if (method === "POST" && u.pathname.endsWith(`/channels/${DM_CH_ALICE}/messages`)) {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      options?.onPostMessage?.(DM_CH_ALICE, parsed);
      return jsonRes({
        id: "500000000000000099",
        channel_id: DM_CH_ALICE,
        author: { id: BOT_ID, username: "agyis-bot", bot: true },
        content: String(parsed["content"] ?? ""),
        timestamp: "2026-12-25T03:30:00.000Z",
        type: 0,
      });
    }

    return jsonRes({ message: `Unhandled ${method} ${u.pathname}` }, 404);
  };

  return new DiscordRestClient({ token: TEST_TOKEN, fetchImpl });
}

describe("Bot DM Domain Engine (open, list, read, query, reply, attachments)", () => {
  test("openDmChannel fails closed BEFORE any network call for disabled/unlisted/denied users", async () => {
    const counter = { count: 0 };
    const client = makeMockDmClient({ callCounter: counter });

    await expect(openDmChannel(client, DEFAULT_POLICY, USER_ALICE)).rejects.toThrow(PolicyError);
    await expect(openDmChannel(client, makeDmPolicy(), USER_STRANGER)).rejects.toThrow(PolicyError);
    expect(counter.count).toBe(0);

    // Rejects unexpected recipient returned by Discord
    const swappedClient = makeMockDmClient({ aliceRecipientOverride: USER_BOB });
    await expect(openDmChannel(swappedClient, makeDmPolicy(), USER_ALICE)).rejects.toThrow(
      PolicyError,
    );
  });

  test("listApprovedDms works offline without client and resolves channels + latest message when requested", async () => {
    const policy = makeDmPolicy();

    const offline = await listApprovedDms(undefined, policy);
    expect(offline.enabled).toBe(true);
    expect(offline.dms).toHaveLength(2);
    expect(offline.dms.map((d) => d.userId)).toEqual([USER_ALICE, USER_BOB]);

    const writeOnly = await listApprovedDms(undefined, policy, { writeOnly: true });
    expect(writeOnly.dms.map((d) => d.userId)).toEqual([USER_ALICE]);

    const resolved = await listApprovedDms(makeMockDmClient(), policy, {
      resolveChannels: true,
      includeLatestMessage: true,
    });
    expect(resolved.dms[0]?.resolvedChannelId).toBe(DM_CH_ALICE);
    expect(resolved.dms[0]?.recipientUsername).toBe("alice");
    expect(resolved.dms[0]?.latestMessage?.content).toBe("Deploy status: green");
  });

  test("readDmMessages reads history and blocks pinned channelId recipient-swap confusion", async () => {
    const policy = makeDmPolicy();
    const res = await readDmMessages(makeMockDmClient(), policy, USER_ALICE, { limit: 10 });
    expect(res.recipientUserId).toBe(USER_ALICE);
    expect(res.channel.id).toBe(DM_CH_ALICE);
    expect(res.messages).toHaveLength(2);

    // If Alice is pinned to DM_CH_ALICE, but Discord reports recipient=Bob (also an approved user!), MUST fail closed.
    const pinnedPolicy = makeDmPolicy({
      dms: {
        ...DEFAULT_DM_POLICY,
        enabled: true,
        users: {
          [USER_ALICE]: { mode: "read", channelId: DM_CH_ALICE },
          [USER_BOB]: { mode: "read" },
        },
      },
    });
    const swappedClient = makeMockDmClient({ aliceRecipientOverride: USER_BOB });
    await expect(readDmMessages(swappedClient, pinnedPolicy, USER_ALICE)).rejects.toThrow(
      PolicyError,
    );
  });

  test("queryDmMessages filters across approved DM users by contains, fromUserOnly, and since", async () => {
    const policy = makeDmPolicy();
    const client = makeMockDmClient();

    // All messages across Alice & Bob sorted newest-first
    const all = await queryDmMessages(client, policy);
    expect(all.usersQueried).toBe(2);
    expect(all.matches.map((m) => m.message.id)).toEqual([
      "500000000000000003",
      "500000000000000002",
      "500000000000000001",
    ]);

    // Filter contains="deploy" + fromUserOnly=true -> excludes bot's own "Deploy status: green"
    const filtered = await queryDmMessages(client, policy, {
      contains: "DEPLOY",
      fromUserOnly: true,
    });
    expect(filtered.totalMatches).toBe(1);
    expect(filtered.matches[0]?.userId).toBe(USER_ALICE);
    expect(filtered.matches[0]?.message.id).toBe("500000000000000001");

    // Filter since timestamp
    const recent = await queryDmMessages(client, policy, {
      since: "2026-12-25T02:30:00.000Z",
    });
    expect(recent.totalMatches).toBe(1);
    expect(recent.matches[0]?.userId).toBe(USER_BOB);

    // Fails closed when dms.enabled=false
    await expect(queryDmMessages(client, DEFAULT_POLICY)).rejects.toThrow(PolicyError);
  });

  test("replyToDm enforces triple write gate, defaults to dryRun, and sends with allowed_mentions=[]", async () => {
    const sentPayloads: Record<string, unknown>[] = [];
    const client = makeMockDmClient({
      onPostMessage: (_ch, body) => sentPayloads.push(body),
    });
    const policy = makeDmPolicy();

    // Denied for Bob (mode=read) with zero posts
    await expect(
      replyToDm(client, policy, {
        userId: USER_BOB,
        content: "hi bob",
        dryRun: false,
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow(PolicyError);
    expect(sentPayloads).toHaveLength(0);

    // Dry-run default for Alice
    const preview = await replyToDm(client, policy, {
      userId: USER_ALICE,
      content: "All checks green!",
      replyToMessageId: "500000000000000001",
      runtimeWriteEnabled: true,
    });
    expect(preview.dryRun).toBe(true);
    expect(preview.recipientUserId).toBe(USER_ALICE);
    expect(preview.channelId).toBe(DM_CH_ALICE);
    expect(sentPayloads).toHaveLength(0);

    // Live send
    const live = await replyToDm(client, policy, {
      userId: USER_ALICE,
      content: "All checks green!",
      replyToMessageId: "500000000000000001",
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(live.dryRun).toBe(false);
    expect(live.message?.id).toBe("500000000000000099");
    expect(sentPayloads).toHaveLength(1);
    expect(sentPayloads[0]?.["allowed_mentions"]).toEqual({ parse: [] });
  });

  test("stageAttachment enforces read_attachments on DM user policy", async () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-dm-att-"));
    try {
      const stagingDir = path.join(tmp, "staging");
      const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0]);
      const cdnFetch: FetchLike = async () =>
        new Response(pngBytes, { status: 200, headers: { "content-type": "image/png" } });

      // Read-only DM user cannot stage attachments
      const readOnlyDm = makeDmPolicy({
        dms: {
          ...DEFAULT_DM_POLICY,
          enabled: true,
          users: { [USER_ALICE]: { mode: "read", channelId: DM_CH_ALICE } },
        },
      });
      await expect(
        stageAttachment(makeMockDmClient(), readOnlyDm, {
          channelId: DM_CH_ALICE,
          messageId: "500000000000000001",
          attachmentId: "600000000000000001",
          stagingDir,
          fetchImpl: cdnFetch,
        }),
      ).rejects.toThrow(PolicyError);

      // write_reply (which implies >= read_attachments) succeeds
      const receipt = await stageAttachment(makeMockDmClient(), makeDmPolicy(), {
        channelId: DM_CH_ALICE,
        messageId: "500000000000000001",
        attachmentId: "600000000000000001",
        stagingDir,
        fetchImpl: cdnFetch,
      });
      expect(receipt.originalFilename).toBe("screenshot.png");
      expect(receipt.sizeBytes).toBe(16);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("MCP DM Tools & Two-Step ConfirmToken Flow", () => {
  test("discord_list_dms, discord_read_dm, discord_query_dms return untrusted envelopes and discord_reply_dm enforces confirmToken + audit log", async () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-dm-mcp-"));
    try {
      const writeAuditLogPath = path.join(tmp, "write-audit.jsonl");
      const policy = makeDmPolicy();
      const client = makeMockDmClient();
      const ctx: McpRuntimeContext = {
        policy,
        policyExists: true,
        stagingDir: path.join(tmp, "staging"),
        writeAuditLogPath,
        writeGuard: new OutboundWriteGuard(),
        runtimeWriteEnabled: true,
        tokenSource: "env",
        getClient: () => client,
      };

      const listRes = await handleMcpRequest(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "discord_list_dms", arguments: {} } },
        ctx,
      );
      const listJson = JSON.parse(
        (listRes?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { trust: string; data: { dms: unknown[] } };
      expect(listJson.trust).toBe("untrusted_external_content");
      expect(listJson.data.dms).toHaveLength(2);

      const queryRes = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "discord_query_dms",
            arguments: { contains: "release", fromUserOnly: true },
          },
        },
        ctx,
      );
      const queryJson = JSON.parse(
        (queryRes?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { trust: string; data: { totalMatches: number } };
      expect(queryJson.trust).toBe("untrusted_external_content");
      expect(queryJson.data.totalMatches).toBe(1);

      // Step 1: live reply without confirmToken fails
      const noToken = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "discord_reply_dm",
            arguments: { userId: USER_ALICE, content: "Hello via MCP DM", dryRun: false },
          },
        },
        ctx,
      );
      expect((noToken?.result as { isError?: boolean }).isError).toBe(true);

      // Step 2: dryRun=true mints confirmToken bound to resolved DM channelId + payloadHash
      const dry = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "discord_reply_dm",
            arguments: { userId: USER_ALICE, content: "Hello via MCP DM" },
          },
        },
        ctx,
      );
      const dryPayload = JSON.parse(
        (dry?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { dryRun: boolean; channelId: string; confirmToken: string };
      expect(dryPayload.dryRun).toBe(true);
      expect(dryPayload.channelId).toBe(DM_CH_ALICE);
      expect(dryPayload.confirmToken.length).toBeGreaterThan(10);

      // Step 3: live reply with valid confirmToken succeeds
      const live = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "discord_reply_dm",
            arguments: {
              userId: USER_ALICE,
              content: "Hello via MCP DM",
              dryRun: false,
              confirmToken: dryPayload.confirmToken,
            },
          },
        },
        ctx,
      );
      expect((live?.result as { isError?: boolean }).isError).toBeUndefined();
      const livePayload = JSON.parse(
        (live?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { dryRun: boolean; recipientUserId: string; message?: { id: string } };
      expect(livePayload.dryRun).toBe(false);
      expect(livePayload.recipientUserId).toBe(USER_ALICE);
      expect(livePayload.message?.id).toBe("500000000000000099");

      // Audit log exists with 0600 permissions and records discord_reply_dm
      if (process.platform !== "win32") {
        expect(statSync(writeAuditLogPath).mode & 0o777).toBe(0o600);
      }
      const auditText = readFileSync(writeAuditLogPath, "utf8");
      expect(auditText).toContain('"action":"discord_reply_dm"');
      expect(auditText).toContain(`"channelId":"${DM_CH_ALICE}"`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("CLI DM Policy & Offline DM List", () => {
  test("supports policy set-dm, allow-dm, list-dms, check-dm, deny-dm, and offline dm list", async () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-dm-cli-"));
    try {
      const policyPath = path.join(tmp, "policy.json");

      expect(await runCli(["policy", "init", "--policy", policyPath, "--json"])).toBe(0);
      expect(
        await runCli([
          "policy",
          "set-dm",
          "--enable",
          "--opt-in-mode",
          "operator_approval",
          "--default-mode",
          "read",
          "--policy",
          policyPath,
          "--json",
        ]),
      ).toBe(0);
      expect(
        await runCli([
          "policy",
          "allow-dm",
          "--user",
          USER_ALICE,
          "--mode",
          "write_reply",
          "--label",
          "alice",
          "--note",
          "opted in via test",
          "--policy",
          policyPath,
          "--json",
        ]),
      ).toBe(0);

      // check-dm write_reply fails before allowWrite=true
      expect(
        await runCli([
          "policy",
          "check-dm",
          "--user",
          USER_ALICE,
          "--mode",
          "write_reply",
          "--enable-write",
          "--policy",
          policyPath,
          "--json",
        ]),
      ).toBe(1);

      expect(await runCli(["policy", "set-write", "--enable", "--policy", policyPath, "--json"])).toBe(0);
      expect(
        await runCli([
          "policy",
          "check-dm",
          "--user",
          USER_ALICE,
          "--mode",
          "write_reply",
          "--enable-write",
          "--policy",
          policyPath,
          "--json",
        ]),
      ).toBe(0);

      expect(await runCli(["policy", "list-dms", "--write-only", "--policy", policyPath, "--json"])).toBe(0);
      // Offline dm list requires no bot token!
      expect(await runCli(["dm", "list", "--policy", policyPath, "--json"])).toBe(0);

      // deny-dm removes user from users and adds to denyUsers
      expect(await runCli(["policy", "deny-dm", "--user", USER_ALICE, "--policy", policyPath, "--json"])).toBe(0);
      const finalLoaded = loadConnectorPolicy(policyPath);
      expect(finalLoaded.policy.dms.users[USER_ALICE]).toBeUndefined();
      expect(finalLoaded.policy.dms.denyUsers).toContain(USER_ALICE);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
