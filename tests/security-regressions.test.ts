// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { readTokenFromFile, SecretStoreError } from "../src/auth/secret-store.ts";
import { runCli } from "../src/cli.ts";
import {
  DEFAULT_POLICY,
  evaluateChannelAccess,
  loadConnectorPolicy,
  PolicyError,
  type ConnectorPolicy,
} from "../src/config/policy.ts";
import {
  assertAllowedCdnUrl,
  AttachmentSecurityError,
  inspectMagicBytes,
  sanitizeAttachmentFilename,
  stageAttachment,
} from "../src/discord/attachments.ts";
import { DiscordRestClient } from "../src/discord/client.ts";
import {
  listAllowlistedChannels,
  listChannelThreads,
} from "../src/discord/reader.ts";
import { addReaction, createForumPost, postReply } from "../src/discord/writer.ts";
import { capPayloadText, handleMcpRequest } from "../src/mcp/server.ts";
import type { McpRuntimeContext } from "../src/mcp/tools.ts";
import { redactText, wrapUntrustedDiscordContent } from "../src/security/redaction.ts";

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "agyis-dc-reg-"));
  if (process.platform !== "win32") chmodSync(dir, 0o700);
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop();
    if (d !== undefined) rmSync(d, { recursive: true, force: true });
  }
});

describe("Security review regressions", () => {
  const guildId = "100000000000000001";
  const chId = "200000000000000001";
  const catId = "200000000000000009";
  const deniedId = "200000000000000099";

  test("redacts underscore-prefixed, hyphen-terminated, and mfa. tokens without corrupting benign URLs", () => {
    const tokenEndingHyphen = "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789-";
    const mfaToken = `mfa.${"A".repeat(84)}`;
    const sample = `prefix_${tokenEndingHyphen} and ${mfaToken} and https://example.com/issues?is=open&ex=1`;

    const res = redactText(sample);
    expect(res.text).not.toContain(tokenEndingHyphen);
    expect(res.text).not.toContain(mfaToken);
    expect(res.text).toContain("https://example.com/issues?is=open&ex=1");

    const benign = redactText("Check https://example.com/issues?is=open&hm=123");
    expect(benign.secretsRedacted).toBe(0);
    expect(benign.text).toBe("Check https://example.com/issues?is=open&hm=123");
  });

  test("literally scrubs active DiscordRestClient token even if non-standard format", async () => {
    const customToken = "custom_nonstandard_bot_secret_value_123456";
    const client = new DiscordRestClient({
      token: customToken,
      fetchImpl: async (input) => {
        if (String(input).endsWith("/users/@me")) {
          return new Response(JSON.stringify({ id: "999", username: "bot", bot: true }), { status: 200 });
        }
        return new Response(JSON.stringify({ message: `echo ${customToken}` }), { status: 400 });
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    try {
      await client.requestJson({ method: "GET", path: "/x", routeTemplate: "/x" });
      expect.unreachable("expected error");
    } catch (error) {
      expect(error instanceof Error ? error.message : String(error)).not.toContain(customToken);
    }
  });

  test("fixes trailing-dot extension bypass, Windows reserved-name truncation, wasm/BOM-shebang, and CDN URL credentials/port", () => {
    expect(sanitizeAttachmentFilename("payload.bat.")).toBe("payload.bat");
    expect(sanitizeAttachmentFilename("CON.foo.txt")).toBe("file_CON.foo.txt");
    const longReserved = `CON.${"a".repeat(130)}`;
    expect(sanitizeAttachmentFilename(longReserved).startsWith("file_CON")).toBe(true);

    expect(inspectMagicBytes(new Uint8Array([0x00, 0x61, 0x73, 0x6d])).isExecutable).toBe(true);
    expect(inspectMagicBytes(new Uint8Array([0xef, 0xbb, 0xbf, 0x23, 0x21])).isExecutable).toBe(true);

    expect(() =>
      assertAllowedCdnUrl("https://user:pass@cdn.discordapp.com/attachments/1/2/a.png"),
    ).toThrow(AttachmentSecurityError);
    expect(() =>
      assertAllowedCdnUrl("https://cdn.discordapp.com:8443/attachments/1/2/a.png"),
    ).toThrow(AttachmentSecurityError);
  });

  test("enforces strict 512 KiB (or custom) ceiling on capPayloadText while preserving untrusted envelope", () => {
    const wrapped = wrapUntrustedDiscordContent({
      messages: Array.from({ length: 120 }, (_, i) => ({
        id: String(i),
        content: `Quote "test" \\ path 🔥 emoji `.repeat(20),
      })),
    });
    const cap = 4096;
    const out = capPayloadText(wrapped, cap);
    expect(Buffer.byteLength(out, "utf8")).toBeLessThanOrEqual(cap);
    const parsed = JSON.parse(out) as { trust: string; truncated: boolean };
    expect(parsed.trust).toBe("untrusted_external_content");
    expect(parsed.truncated).toBe(true);
  });

  test("short-circuits preflight policy checks with zero REST calls and prevents Category parentId over-grant", async () => {
    let fetchCalls = 0;
    const client = new DiscordRestClient({
      token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
      fetchImpl: async () => {
        fetchCalls += 1;
        return new Response("should not be called", { status: 500 });
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    const policy: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      allowWrite: false,
      guilds: {
        [guildId]: {
          channels: { [catId]: { mode: "read", includeChildThreads: true } },
          denyChannels: [deniedId],
        },
      },
    };

    // Closed write gate fails BEFORE any REST call
    await expect(
      postReply(client, policy, {
        channelId: chId,
        content: "hi",
        runtimeWriteEnabled: false,
      }),
    ).rejects.toThrow(PolicyError);
    expect(fetchCalls).toBe(0);

    // Unconfigured guild returns empty BEFORE any REST call
    const chList = await listAllowlistedChannels(client, policy, "999999999999999999");
    expect(chList.channels.length).toBe(0);
    expect(fetchCalls).toBe(0);

    // Text channel (type 0) under allowlisted Category (type 4) must NOT inherit includeChildThreads
    const catChildDecision = evaluateChannelAccess(policy, {
      guildId,
      channelId: chId,
      channelType: 0,
      parentChannelId: catId,
      requiredMode: "read",
    });
    expect(catChildDecision.allowed).toBe(false);

    // Public thread (type 11) under allowlisted parent DOES inherit
    const threadDecision = evaluateChannelAccess(policy, {
      guildId,
      channelId: chId,
      channelType: 11,
      parentChannelId: catId,
      requiredMode: "read",
    });
    expect(threadDecision.allowed).toBe(true);
  });

  test("blocks secrets in forum title, dot-segment traversal in addReaction, and paginates @me private archived by snowflake", async () => {
    const queries: string[] = [];
    const client = new DiscordRestClient({
      token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
      fetchImpl: async (input) => {
        const u = new URL(String(input));
        if (u.pathname.endsWith("/users/@me")) {
          return new Response(JSON.stringify({ id: "999", username: "bot", bot: true }), { status: 200 });
        }
        if (u.pathname.endsWith(`/channels/${chId}`)) {
          return new Response(JSON.stringify({ id: chId, type: 15, guild_id: guildId }), { status: 200 });
        }
        if (u.pathname.endsWith("/users/@me/threads/archived/private")) {
          queries.push(u.search);
          if (!u.searchParams.has("before")) {
            return new Response(
              JSON.stringify({
                threads: [
                  {
                    id: "500000000000000001",
                    type: 12,
                    guild_id: guildId,
                    parent_id: chId,
                    thread_metadata: { archived: true, archive_timestamp: "2026-01-01T00:00:00Z" },
                  },
                ],
                has_more: true,
              }),
              { status: 200 },
            );
          }
          return new Response(JSON.stringify({ threads: [], has_more: false }), { status: 200 });
        }
        return new Response(JSON.stringify({ threads: [], has_more: false }), { status: 200 });
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    const policy: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      allowWrite: true,
      guilds: {
        [guildId]: {
          channels: { [chId]: { mode: "write_thread", includeChildThreads: true } },
          denyChannels: [],
        },
      },
    };

    await expect(
      createForumPost(client, policy, {
        forumChannelId: chId,
        title: "leak MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
        content: "ok",
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow("forum post title");

    await expect(
      addReaction(client, policy, {
        channelId: chId,
        messageId: "300000000000000001",
        emoji: "..",
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow("Invalid Discord emoji");

    await listChannelThreads(client, policy, chId, {
      includeActive: false,
      includePublicArchived: false,
      includeJoinedPrivateArchived: true,
      maxPages: 2,
    });
    expect(queries[1]).toContain("before=500000000000000001");
  });

  test("rejects dangling symlinks on policy.json and token file", () => {
    const dir = makeTempDir();
    const danglingPolicy = path.join(dir, "policy.json");
    const danglingToken = path.join(dir, "token");
    symlinkSync(path.join(dir, "nonexistent-1"), danglingPolicy);
    symlinkSync(path.join(dir, "nonexistent-2"), danglingToken);

    expect(() => loadConnectorPolicy(danglingPolicy)).toThrow(PolicyError);
    expect(() => readTokenFromFile(danglingToken)).toThrow(SecretStoreError);
  });

  test("rejects copyToBrowserRefArtifactDir symlink/missing/root-escape, wraps MCP attachment receipt, and rejects unknown CLI flags", async () => {
    const rootDir = makeTempDir();
    const outsideDir = makeTempDir();
    const stagingDir = makeTempDir();
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

    const policy: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      guilds: {
        [guildId]: {
          channels: { [chId]: { mode: "read_attachments", includeChildThreads: true } },
          denyChannels: [],
        },
      },
    };

    const client = new DiscordRestClient({
      token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
      fetchImpl: async (input) => {
        const u = String(input);
        if (u.endsWith("/users/@me")) {
          return new Response(JSON.stringify({ id: "999", username: "bot", bot: true }), { status: 200 });
        }
        if (u.endsWith(`/channels/${chId}`)) {
          return new Response(JSON.stringify({ id: chId, type: 0, guild_id: guildId }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            id: "300000000000000001",
            channel_id: chId,
            author: { id: "1", username: "u", bot: false },
            content: "",
            timestamp: "2026-01-01T00:00:00Z",
            attachments: [
              {
                id: "400000000000000001",
                filename: "pic.png",
                size: pngBytes.byteLength,
                url: "https://cdn.discordapp.com/attachments/1/2/pic.png?ex=ffffffff&is=1&hm=abc",
                content_type: "image/png",
              },
            ],
          }),
          { status: 200 },
        );
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    await expect(
      stageAttachment(client, policy, {
        channelId: chId,
        messageId: "300000000000000001",
        attachmentId: "400000000000000001",
        stagingDir,
        copyToBrowserRefArtifactDir: outsideDir,
        allowedBrowserRefRootDir: rootDir,
        fetchImpl: async () => new Response(pngBytes, { status: 200 }),
      }),
    ).rejects.toThrow(AttachmentSecurityError);

    const ctx: McpRuntimeContext = {
      policy,
      policyExists: true,
      stagingDir,
      runtimeWriteEnabled: false,
      tokenSource: "keyring",
      getClient: () => client,
      cdnFetchImpl: async () => new Response(pngBytes, { status: 200 }),
    };

    // MCP rejects copyToBrowserRefArtifactDir when DISCORD_BROWSER_REF_ROOT not configured
    const copyBlocked = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "discord_stage_attachment",
          arguments: {
            channelId: chId,
            messageId: "300000000000000001",
            attachmentId: "400000000000000001",
            copyToBrowserRefArtifactDir: outsideDir,
          },
        },
      },
      ctx,
    );
    expect((copyBlocked?.result as { isError?: boolean }).isError).toBe(true);

    // MCP wraps staged attachment receipt in untrusted_external_content envelope
    const staged = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "discord_stage_attachment",
          arguments: {
            channelId: chId,
            messageId: "300000000000000001",
            attachmentId: "400000000000000001",
          },
        },
      },
      ctx,
    );
    const text = (staged?.result as { content: { text: string }[] }).content[0]?.text ?? "";
    expect(JSON.parse(text).trust).toBe("untrusted_external_content");

    // MCP rejects maxPages: 0
    const badPages = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "discord_list_threads",
          arguments: { channelId: chId, maxPages: 0 },
        },
      },
      ctx,
    );
    expect((badPages?.result as { isError?: boolean }).isError).toBe(true);

    // Unknown CLI flag exits 2
    expect(await runCli(["status", "--bogus-flag"])).toBe(2);
  });
});
