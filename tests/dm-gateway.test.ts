// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, statSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { runCli } from "../src/cli.ts";
import {
  DEFAULT_DM_POLICY,
  DEFAULT_POLICY,
  hashDmInviteCode,
  loadConnectorPolicy,
  saveConnectorPolicy,
  type ConnectorPolicy,
} from "../src/config/policy.ts";
import { DiscordRestClient, type FetchLike } from "../src/discord/client.ts";
import {
  createEmptyDmInbox,
  DmInboxError,
  listDmInboxEntries,
  loadDmInbox,
  markDmApprovedInInbox,
  markDmReadInInbox,
  markDmStatusInInbox,
  recordIncomingApprovedDm,
  saveDmInbox,
  upsertPendingOptInRequest,
} from "../src/discord/dm-inbox.ts";
import {
  approveDmRequest,
  DmConsentProcessor,
  rejectDmRequest,
} from "../src/discord/dm-optin.ts";
import {
  createDmGatewayListener,
  DISCORD_GATEWAY_INTENTS,
  DiscordDmGateway,
  type GatewaySocketLike,
} from "../src/discord/gateway.ts";
import { handleMcpRequest } from "../src/mcp/server.ts";
import type { McpRuntimeContext } from "../src/mcp/tools.ts";

const TEST_TOKEN = "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123";
const BOT_ID = "999999999999999999";
const USER_ALICE = "300000000000000001";
const USER_BOB = "300000000000000002";
const USER_DENIED = "300000000000000003";
const DM_CH_ALICE = "400000000000000001";
const DM_CH_BOB = "400000000000000002";

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

class FakeGatewaySocket implements GatewaySocketLike {
  readyState = 1;
  readonly sent: Record<string, unknown>[] = [];
  readonly url: string;
  closedCode: number | undefined;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { readonly data: unknown }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onclose: ((event: { readonly code?: number | undefined; readonly reason?: string | undefined }) => void) | null = null;

  constructor(url: string) {
    this.url = url;
  }

  send(data: string): void {
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closedCode = code;
    this.onclose?.({ code, reason });
  }

  emitServer(payload: Record<string, unknown>): void {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }
}

describe("DM Inbox Store (0600, redaction, bounded eviction, unread cursors)", () => {
  test("saves with 0600 permissions, redacts secrets in notes, and rejects symlinks/loose permissions", () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-inbox-"));
    try {
      const inboxPath = path.join(tmp, "dm-inbox.json");
      let state = createEmptyDmInbox("2026-12-25T00:00:00.000Z", 10);
      state = upsertPendingOptInRequest(state, {
        userId: USER_ALICE,
        username: "alice",
        channelId: DM_CH_ALICE,
        messageId: "500000000000000001",
        requestNote: `please approve token=${TEST_TOKEN}`,
        nowIso: "2026-12-25T00:01:00.000Z",
      });
      saveDmInbox(inboxPath, state);

      if (process.platform !== "win32") {
        expect(statSync(inboxPath).mode & 0o777).toBe(0o600);
      }
      const loaded = loadDmInbox(inboxPath);
      expect(loaded.exists).toBe(true);
      expect(loaded.state.entries[USER_ALICE]?.requestNote).not.toContain(TEST_TOKEN);
      expect(loaded.state.entries[USER_ALICE]?.requestNote).toContain("[REDACTED");

      // Reject symlink
      const linkPath = path.join(tmp, "link-inbox.json");
      symlinkSync(inboxPath, linkPath);
      expect(() => loadDmInbox(linkPath)).toThrow(DmInboxError);

      // Reject loose file permissions
      if (process.platform !== "win32") {
        chmodSync(inboxPath, 0o644);
        expect(() => loadDmInbox(inboxPath)).toThrow(DmInboxError);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("prunes oldest rejected/opted_out before approved and tracks unread count + deduplication", () => {
    let state = createEmptyDmInbox("2026-12-25T00:00:00.000Z", 10);
    state = markDmApprovedInInbox(state, {
      userId: USER_ALICE,
      channelId: DM_CH_ALICE,
      nowIso: "2026-12-25T00:00:01.000Z",
    });
    for (let i = 0; i < 12; i += 1) {
      const uid = `3000000000000001${String(i).padStart(2, "0")}`;
      state = markDmStatusInInbox(state, uid, "rejected", `2026-12-25T00:01:${String(i).padStart(2, "0")}.000Z`);
    }
    expect(Object.keys(state.entries)).toHaveLength(10);
    expect(state.entries[USER_ALICE]?.status).toBe("approved");

    state = recordIncomingApprovedDm(state, {
      userId: USER_ALICE,
      channelId: DM_CH_ALICE,
      messageId: "500000000000000010",
      nowIso: "2026-12-25T00:05:00.000Z",
    });
    // Duplicate messageId should not double-increment unreadCount
    state = recordIncomingApprovedDm(state, {
      userId: USER_ALICE,
      channelId: DM_CH_ALICE,
      messageId: "500000000000000010",
      nowIso: "2026-12-25T00:05:01.000Z",
    });
    expect(state.entries[USER_ALICE]?.unreadCount).toBe(1);

    const marked = markDmReadInInbox(state, USER_ALICE, "2026-12-25T00:06:00.000Z");
    expect(marked.updated).toBe(true);
    expect(marked.state.entries[USER_ALICE]?.unreadCount).toBe(0);
    expect(marked.state.entries[USER_ALICE]?.lastReadMessageId).toBe("500000000000000010");
  });
});

describe("DmConsentProcessor (!optin, !optout, operator approval, invite_code)", () => {
  test("operator_approval queues pending, suppresses spam acks, promotes on approve, tracks unread, and revokes on !optout", () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-optin-"));
    try {
      const policyPath = path.join(tmp, "policy.json");
      const inboxPath = path.join(tmp, "dm-inbox.json");
      let clockMs = Date.parse("2026-12-25T01:00:00.000Z");

      const policy: ConnectorPolicy = {
        ...DEFAULT_POLICY,
        dms: {
          ...DEFAULT_DM_POLICY,
          enabled: true,
          optInMode: "operator_approval",
          defaultApprovedMode: "read",
          denyUsers: [USER_DENIED],
        },
      };
      saveConnectorPolicy(policyPath, policy);

      const proc = new DmConsentProcessor({
        policyPath,
        inboxPath,
        now: () => clockMs,
        ackCooldownMs: 60_000,
      });

      // Random message from unapproved user is silently ignored
      const ignored = proc.processIncomingDm({
        messageId: "500000000000000001",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "hello random",
      });
      expect(ignored.outcome).toBe("ignored_unapproved");
      expect(ignored.ackReply).toBeUndefined();

      // Denied user sending !optin is silently ignored
      const denied = proc.processIncomingDm({
        messageId: "500000000000000002",
        channelId: "400000000000000003",
        authorId: USER_DENIED,
        authorBot: false,
        content: "!optin",
      });
      expect(denied.outcome).toBe("ignored_denied_user");
      expect(denied.ackReply).toBeUndefined();

      // Alice sends !optin -> queued pending + ack reply
      const queued = proc.processIncomingDm({
        messageId: "500000000000000003",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "!optin need build alerts",
      });
      expect(queued.outcome).toBe("optin_queued_pending");
      expect(queued.ackReply).toContain("operator approval");
      expect(loadConnectorPolicy(policyPath).policy.dms.users[USER_ALICE]).toBeUndefined();

      // Immediate second !optin within 60s cooldown suppresses duplicate ack
      const repeat = proc.processIncomingDm({
        messageId: "500000000000000004",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "!optin again",
      });
      expect(repeat.outcome).toBe("optin_queued_pending");
      expect(repeat.ackReply).toBeUndefined();

      // Operator approves Alice
      const approved = approveDmRequest({
        policyPath,
        inboxPath,
        userId: USER_ALICE,
        mode: "write_reply",
      });
      expect(approved.mode).toBe("write_reply");
      expect(approved.channelId).toBe(DM_CH_ALICE);
      expect(loadConnectorPolicy(policyPath).policy.dms.users[USER_ALICE]?.mode).toBe("write_reply");

      // Alice sends a normal DM -> recorded_unread
      clockMs += 120_000;
      const incoming = proc.processIncomingDm({
        messageId: "500000000000000005",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "status please",
      });
      expect(incoming.outcome).toBe("recorded_unread");
      expect(loadDmInbox(inboxPath).state.entries[USER_ALICE]?.unreadCount).toBe(1);

      // Alice sends !optout -> immediately revoked from policy.json and marked opted_out
      const out = proc.processIncomingDm({
        messageId: "500000000000000006",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "!optout",
      });
      expect(out.outcome).toBe("opted_out");
      expect(out.ackReply).toContain("opted out");
      expect(loadConnectorPolicy(policyPath).policy.dms.users[USER_ALICE]).toBeUndefined();
      expect(loadDmInbox(inboxPath).state.entries[USER_ALICE]?.status).toBe("opted_out");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("invite_code mode verifies constant-time SHA-256 hash, rate-limits bad attempts, and auto-approves valid code", () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-invite-"));
    try {
      const policyPath = path.join(tmp, "policy.json");
      const inboxPath = path.join(tmp, "dm-inbox.json");
      const secretCode = "psl-beta-2026";
      saveConnectorPolicy(policyPath, {
        ...DEFAULT_POLICY,
        dms: {
          ...DEFAULT_DM_POLICY,
          enabled: true,
          optInMode: "invite_code",
          defaultApprovedMode: "read_attachments",
          inviteCodeSha256: hashDmInviteCode(secretCode),
        },
      });

      const proc = new DmConsentProcessor({
        policyPath,
        inboxPath,
        maxCodeFailuresPerHour: 2,
      });

      // Two bad attempts -> third is rate limited
      expect(
        proc.processIncomingDm({
          messageId: "500000000000000010",
          channelId: DM_CH_BOB,
          authorId: USER_BOB,
          authorBot: false,
          content: "!optin wrong1",
        }).outcome,
      ).toBe("optin_invalid_code");
      expect(
        proc.processIncomingDm({
          messageId: "500000000000000011",
          channelId: DM_CH_BOB,
          authorId: USER_BOB,
          authorBot: false,
          content: "!optin wrong2",
        }).outcome,
      ).toBe("optin_invalid_code");
      expect(
        proc.processIncomingDm({
          messageId: "500000000000000012",
          channelId: DM_CH_BOB,
          authorId: USER_BOB,
          authorBot: false,
          content: `!optin ${secretCode}`,
        }).outcome,
      ).toBe("optin_rate_limited");

      // Alice provides valid code on first try -> auto-approved!
      const ok = proc.processIncomingDm({
        messageId: "500000000000000013",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: `!optin ${secretCode}`,
      });
      expect(ok.outcome).toBe("optin_auto_approved");
      const loaded = loadConnectorPolicy(policyPath).policy;
      expect(loaded.dms.users[USER_ALICE]?.mode).toBe("read_attachments");
      expect(loaded.dms.users[USER_ALICE]?.channelId).toBe(DM_CH_ALICE);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("Zero-Dep DiscordDmGateway & Listener Integration", () => {
  test("identifies with DIRECT_MESSAGES intent only, ignores guild messages, handles DM !optin + auto-ack, resumes on RECONNECT, and rejects fatal close 4004", async () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-gw-"));
    try {
      const policyPath = path.join(tmp, "policy.json");
      const inboxPath = path.join(tmp, "dm-inbox.json");
      saveConnectorPolicy(policyPath, {
        ...DEFAULT_POLICY,
        dms: { ...DEFAULT_DM_POLICY, enabled: true, optInMode: "operator_approval" },
      });

      const ackBodies: Record<string, unknown>[] = [];
      const fetchImpl: FetchLike = async (url, init) => {
        const u = new URL(url);
        const method = init?.method ?? "GET";
        if (method === "GET" && u.pathname.endsWith("/users/@me")) {
          return jsonRes({ id: BOT_ID, username: "agyis-bot", bot: true });
        }
        if (method === "GET" && u.pathname.endsWith("/gateway/bot")) {
          return jsonRes({ url: "wss://gateway.discord.gg" });
        }
        if (method === "POST" && u.pathname.endsWith(`/channels/${DM_CH_ALICE}/messages`)) {
          ackBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
          return jsonRes({
            id: "500000000000000099",
            channel_id: DM_CH_ALICE,
            author: { id: BOT_ID, username: "agyis-bot", bot: true },
            content: "ack",
            timestamp: "2026-12-25T02:00:00.000Z",
            type: 0,
          });
        }
        return jsonRes({ message: "not found" }, 404);
      };

      const client = new DiscordRestClient({ token: TEST_TOKEN, fetchImpl });
      const sockets: FakeGatewaySocket[] = [];
      const controller = new AbortController();
      const processedOutcomes: string[] = [];

      const listener = createDmGatewayListener({
        token: TEST_TOKEN,
        client,
        policyPath,
        inboxPath,
        signal: controller.signal,
        webSocketFactory: (url) => {
          const s = new FakeGatewaySocket(url);
          sockets.push(s);
          return s;
        },
        onProcessed: (res) => {
          processedOutcomes.push(res.outcome);
        },
      });

      const runPromise = listener.start();
      await new Promise((r) => setTimeout(r, 10));
      expect(sockets).toHaveLength(1);
      const sock1 = sockets[0]!;
      expect(sock1.url).toBe("wss://gateway.discord.gg/?v=10&encoding=json");

      // Server sends HELLO -> client sends IDENTIFY with DIRECT_MESSAGES intent only
      sock1.emitServer({ op: 10, d: { heartbeat_interval: 60_000 } });
      expect(sock1.sent).toHaveLength(1);
      expect(sock1.sent[0]?.["op"]).toBe(2);
      const identifyData = sock1.sent[0]?.["d"] as { intents: number };
      expect(identifyData.intents).toBe(DISCORD_GATEWAY_INTENTS.DIRECT_MESSAGES);

      // Server sends READY
      sock1.emitServer({
        op: 0,
        s: 1,
        t: "READY",
        d: {
          session_id: "sess_123",
          resume_gateway_url: "wss://resume.discord.gg",
          user: { id: BOT_ID, username: "agyis-bot", bot: true },
        },
      });

      // Guild MESSAGE_CREATE (has guild_id) MUST be ignored
      sock1.emitServer({
        op: 0,
        s: 2,
        t: "MESSAGE_CREATE",
        d: {
          id: "500000000000000020",
          channel_id: "200000000000000001",
          guild_id: "100000000000000001",
          author: { id: USER_ALICE, username: "alice", bot: false },
          content: "!optin",
        },
      });

      // Direct MESSAGE_CREATE (no guild_id) -> queued pending + auto-ack posted
      sock1.emitServer({
        op: 0,
        s: 3,
        t: "MESSAGE_CREATE",
        d: {
          id: "500000000000000021",
          channel_id: DM_CH_ALICE,
          author: { id: USER_ALICE, username: "alice", bot: false },
          content: "!optin hello",
        },
      });
      await new Promise((r) => setTimeout(r, 15));

      expect(processedOutcomes).toEqual(["optin_queued_pending"]);
      expect(ackBodies).toHaveLength(1);
      expect(ackBodies[0]?.["allowed_mentions"]).toEqual({ parse: [] });
      expect(listDmInboxEntries(loadDmInbox(inboxPath).state, { status: "pending" })).toHaveLength(1);

      // Graceful shutdown via AbortController
      controller.abort();
      await runPromise;

      // Dedicated RECONNECT (op 7) -> RESUME (op 6) test with fast reconnect delay
      const resumeSockets: FakeGatewaySocket[] = [];
      const resumeController = new AbortController();
      const resumeGw = new DiscordDmGateway({
        token: TEST_TOKEN,
        client,
        baseReconnectDelayMs: 100,
        signal: resumeController.signal,
        onDmMessage: () => undefined,
        webSocketFactory: (url) => {
          const s = new FakeGatewaySocket(url);
          resumeSockets.push(s);
          return s;
        },
      });
      const resumePromise = resumeGw.start();
      await new Promise((r) => setTimeout(r, 10));
      resumeSockets[0]!.emitServer({ op: 10, d: { heartbeat_interval: 60_000 } });
      resumeSockets[0]!.emitServer({
        op: 0,
        s: 7,
        t: "READY",
        d: { session_id: "sess_resume", resume_gateway_url: "wss://resume.discord.gg", user: { id: BOT_ID, username: "agyis-bot", bot: true } },
      });
      resumeSockets[0]!.emitServer({ op: 7, d: null });
      await new Promise((r) => setTimeout(r, 140));
      expect(resumeSockets).toHaveLength(2);
      expect(resumeSockets[1]!.url).toBe("wss://resume.discord.gg/?v=10&encoding=json");
      resumeSockets[1]!.emitServer({ op: 10, d: { heartbeat_interval: 60_000 } });
      expect(resumeSockets[1]!.sent[0]?.["op"]).toBe(6);
      expect((resumeSockets[1]!.sent[0]?.["d"] as { token: string; session_id: string; seq: number })).toEqual({
        token: TEST_TOKEN,
        session_id: "sess_resume",
        seq: 7,
      });
      resumeController.abort();
      await resumePromise;

      // Fatal close code 4004 rejects immediately without reconnect loop
      const fatalSockets: FakeGatewaySocket[] = [];
      const fatalGw = new DiscordDmGateway({
        token: TEST_TOKEN,
        client,
        onDmMessage: () => undefined,
        webSocketFactory: (url) => {
          const s = new FakeGatewaySocket(url);
          fatalSockets.push(s);
          return s;
        },
      });
      const fatalPromise = fatalGw.start();
      await new Promise((r) => setTimeout(r, 10));
      fatalSockets[0]!.close(4004, "Authentication failed");
      await expect(fatalPromise).rejects.toThrow("4004");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("CLI & MCP Inbox Integration (requests, approve, reject, mark-read, unreadOnly)", () => {
  test("drives full opt-in request -> MCP inspect -> CLI approve -> unread filter -> MCP mark-read flow", async () => {
    const tmp = mkdtempSync(path.join(tmpdir(), "agyis-inbox-flow-"));
    try {
      const policyPath = path.join(tmp, "policy.json");
      const inboxPath = path.join(tmp, "dm-inbox.json");
      saveConnectorPolicy(policyPath, {
        ...DEFAULT_POLICY,
        dms: { ...DEFAULT_DM_POLICY, enabled: true, optInMode: "operator_approval" },
      });

      const proc = new DmConsentProcessor({ policyPath, inboxPath });
      proc.processIncomingDm({
        messageId: "500000000000000030",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "!optin let me ping your agent",
      });
      proc.processIncomingDm({
        messageId: "500000000000000031",
        channelId: DM_CH_BOB,
        authorId: USER_BOB,
        authorUsername: "bob",
        authorBot: false,
        content: "!optin",
      });

      const mcpCtx: McpRuntimeContext = {
        getPolicy: () => loadConnectorPolicy(policyPath),
        stagingDir: path.join(tmp, "staging"),
        dmInboxPath: inboxPath,
        runtimeWriteEnabled: false,
        tokenSource: "none",
        getClient: () => {
          throw new Error("should not call Discord API for offline inbox operations");
        },
      };

      // MCP discord_status reports 2 pending requests
      const statusRes = await handleMcpRequest(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "discord_status", arguments: {} } },
        mcpCtx,
      );
      const statusJson = JSON.parse(
        (statusRes?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { pendingDmRequestCount: number };
      expect(statusJson.pendingDmRequestCount).toBe(2);

      // MCP discord_list_dm_requests returns untrusted envelope with 2 pending requests
      const reqRes = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "discord_list_dm_requests", arguments: { status: "pending" } },
        },
        mcpCtx,
      );
      const reqJson = JSON.parse(
        (reqRes?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { trust: string; data: { count: number } };
      expect(reqJson.trust).toBe("untrusted_external_content");
      expect(reqJson.data.count).toBe(2);

      // Operator approves Alice and rejects+denies Bob via CLI
      expect(
        await runCli([
          "dm",
          "approve",
          "--user",
          USER_ALICE,
          "--mode",
          "write_reply",
          "--policy",
          policyPath,
          "--inbox",
          inboxPath,
          "--json",
        ]),
      ).toBe(0);
      expect(
        await runCli([
          "dm",
          "reject",
          "--user",
          USER_BOB,
          "--deny",
          "--policy",
          policyPath,
          "--inbox",
          inboxPath,
          "--json",
        ]),
      ).toBe(0);
      expect(
        await runCli(["dm", "requests", "--status", "all", "--policy", policyPath, "--inbox", inboxPath, "--json"]),
      ).toBe(0);

      // Alice sends an incoming message -> unreadCount=1
      proc.processIncomingDm({
        messageId: "500000000000000032",
        channelId: DM_CH_ALICE,
        authorId: USER_ALICE,
        authorUsername: "alice",
        authorBot: false,
        content: "hey agent!",
      });

      // MCP discord_list_dms with unreadOnly=true returns Alice with unreadCount=1
      const unreadRes = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "discord_list_dms", arguments: { unreadOnly: true } },
        },
        mcpCtx,
      );
      const unreadJson = JSON.parse(
        (unreadRes?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
      ) as { data: { dms: { userId: string; unreadCount: number }[] } };
      expect(unreadJson.data.dms).toHaveLength(1);
      expect(unreadJson.data.dms[0]?.userId).toBe(USER_ALICE);
      expect(unreadJson.data.dms[0]?.unreadCount).toBe(1);

      // MCP discord_mark_dm_read resets Alice's unreadCount to 0 and blocks denied Bob
      const markOk = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "discord_mark_dm_read", arguments: { userId: USER_ALICE } },
        },
        mcpCtx,
      );
      expect((markOk?.result as { isError?: boolean }).isError).toBeUndefined();
      expect(loadDmInbox(inboxPath).state.entries[USER_ALICE]?.unreadCount).toBe(0);

      const markDenied = await handleMcpRequest(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "discord_mark_dm_read", arguments: { userId: USER_BOB } },
        },
        mcpCtx,
      );
      expect((markDenied?.result as { isError?: boolean }).isError).toBe(true);

      // rejectDmRequest helper sanity check
      const rej = rejectDmRequest({ policyPath, inboxPath, userId: USER_ALICE });
      expect(rej.rejected).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
