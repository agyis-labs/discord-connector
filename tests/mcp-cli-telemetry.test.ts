// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";

import { runCli } from "../src/cli.ts";
import { DEFAULT_POLICY, type ConnectorPolicy } from "../src/config/policy.ts";
import { DiscordRestClient } from "../src/discord/client.ts";
import { handleMcpRequest } from "../src/mcp/server.ts";
import type { McpRuntimeContext } from "../src/mcp/tools.ts";
import { buildAuditRecord, formatAuditJsonl } from "../src/telemetry/audit.ts";

const GUILD_ID = "100000000000000001";
const CH_ID = "200000000000000001";

function makeMcpContext(
  policy: ConnectorPolicy,
  runtimeWriteEnabled: boolean,
): McpRuntimeContext {
  const client = new DiscordRestClient({
    token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
    fetchImpl: async (input) => {
      const u = String(input);
      if (u.endsWith("/users/@me")) {
        return new Response(JSON.stringify({ id: "999", username: "agyis-bot", bot: true }), {
          status: 200,
        });
      }
      if (u.endsWith(`/channels/${CH_ID}`)) {
        return new Response(JSON.stringify({ id: CH_ID, type: 0, guild_id: GUILD_ID, name: "general" }), {
          status: 200,
        });
      }
      if (u.includes(`/channels/${CH_ID}/messages`)) {
        return new Response(
          JSON.stringify([
            {
              id: "300000000000000001",
              channel_id: CH_ID,
              author: { id: "1", username: "user1", bot: false },
              content: "Hello from Discord!",
              timestamp: "2026-01-01T00:00:00Z",
              type: 0,
            },
          ]),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    },
    rateLimiterOptions: { sleep: async () => {} },
  });

  return {
    policy,
    policyExists: true,
    stagingDir: "/tmp/unused-staging",
    runtimeWriteEnabled,
    tokenSource: "keyring",
    getClient: () => client,
  };
}

describe("Stdio MCP Server contract", () => {
  const readPolicy: ConnectorPolicy = {
    ...DEFAULT_POLICY,
    allowWrite: false,
    guilds: {
      [GUILD_ID]: {
        channels: { [CH_ID]: { mode: "read", includeChildThreads: true } },
        denyChannels: [],
      },
    },
  };

  test("registers only 12 read-only tools by default and hides write tools", async () => {
    const ctx = makeMcpContext(readPolicy, false);

    const init = await handleMcpRequest(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
      ctx,
    );
    expect(init?.error).toBeUndefined();

    const list = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, ctx);
    const tools = (list?.result as { tools: { name: string }[] }).tools;
    expect(tools.length).toBe(12);
    expect(tools.some((t) => t.name === "discord_post_reply")).toBe(false);
    expect(tools.some((t) => t.name === "discord_reply_dm")).toBe(false);
    expect(tools.some((t) => t.name === "discord_list_dms")).toBe(true);
    expect(tools.some((t) => t.name === "discord_read_dm")).toBe(true);
    expect(tools.some((t) => t.name === "discord_query_dms")).toBe(true);
    expect(tools.some((t) => t.name === "discord_list_dm_requests")).toBe(true);
    expect(tools.some((t) => t.name === "discord_mark_dm_read")).toBe(true);

    // Attempting write tool in read-only profile fails cleanly
    const writeAttempt = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "discord_post_reply", arguments: { channelId: CH_ID, content: "hi" } },
      },
      ctx,
    );
    expect((writeAttempt?.result as { isError?: boolean }).isError).toBe(true);

    // Read tool returns untrusted_external_content envelope
    const readCall = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "discord_read_messages", arguments: { channelId: CH_ID, limit: 5 } },
      },
      ctx,
    );
    const text = (readCall?.result as { content: { text: string }[] }).content[0]?.text ?? "";
    const parsed = JSON.parse(text) as { trust: string; source: string };
    expect(parsed.trust).toBe("untrusted_external_content");
    expect(parsed.source).toBe("discord");
  });

  test("exposes write tools only when BOTH policy.allowWrite and runtimeWriteEnabled are true", async () => {
    const writePolicy: ConnectorPolicy = {
      ...readPolicy,
      allowWrite: true,
      guilds: {
        [GUILD_ID]: {
          channels: { [CH_ID]: { mode: "write_reply", includeChildThreads: true } },
          denyChannels: [],
        },
      },
    };

    const listDisabledRuntime = await handleMcpRequest(
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      makeMcpContext(writePolicy, false),
    );
    expect((listDisabledRuntime?.result as { tools: unknown[] }).tools.length).toBe(12);

    const listEnabled = await handleMcpRequest(
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      makeMcpContext(writePolicy, true),
    );
    expect((listEnabled?.result as { tools: unknown[] }).tools.length).toBe(18);
  });
});

describe("CLI entrypoints & Audit Pipeline v2 JSONL", () => {
  test("rejects --token on argv with exit code 2 and supports manifest/invite commands", async () => {
    const errCode = await runCli(["messages", "--token", "secret_token"]);
    expect(errCode).toBe(2);

    expect(await runCli(["--version"])).toBe(0);
    expect(await runCli(["status", "--manifest", "--json"])).toBe(0);
    expect(await runCli(["invite", "--client-id", "123456789012345678", "--json"])).toBe(0);
  });

  test("emits metadata-only redacted audit.v2 JSONL", () => {
    const rec = buildAuditRecord({
      action: "read_messages",
      guildId: GUILD_ID,
      channelId: CH_ID,
      outcome: "ok",
      itemCount: 12,
      detail: "token=MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
    });
    const line = formatAuditJsonl([rec]);
    expect(line).toContain('"schema":"audit.v2"');
    expect(line).toContain('"source":"discord-connector"');
    expect(line).not.toContain("MTIzNDU2Nzg5MDEyMzQ1Njc4");
  });
});
