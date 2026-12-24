// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { runCli } from "../src/cli.ts";
import {
  DEFAULT_POLICY,
  listApprovedChannels,
  loadConnectorPolicy,
  type ConnectorPolicy,
} from "../src/config/policy.ts";
import { DiscordRestClient, type FetchLike } from "../src/discord/client.ts";
import {
  chunkDiscordMessage,
  OutboundWriteGuard,
  prepareOutboundAttachments,
  validateOutboundEmbeds,
  WriteGuardError,
} from "../src/discord/write-guards.ts";
import { createThread, editMessage, postReply } from "../src/discord/writer.ts";
import { handleMcpRequest } from "../src/mcp/server.ts";
import type { McpRuntimeContext } from "../src/mcp/tools.ts";

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "agyis-dc-post-"));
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

const GUILD_ID = "100000000000000001";
const WRITE_CH = "200000000000000010";
const FORUM_CH = "200000000000000011";
const MSG_ID = "300000000000000010";

const WRITE_POLICY: ConnectorPolicy = {
  ...DEFAULT_POLICY,
  allowWrite: true,
  guilds: {
    [GUILD_ID]: {
      label: "approved-guild",
      channels: {
        [WRITE_CH]: { mode: "write_thread", includeChildThreads: true, note: "release updates" },
        [FORUM_CH]: { mode: "write_thread", includeChildThreads: true },
      },
      denyChannels: [],
    },
  },
  limits: {
    ...DEFAULT_POLICY.limits,
    maxWritesPerMinute: 2,
    duplicateWindowSeconds: 60,
    requireDryRunConfirmation: true,
    maxUploadBytes: 1024,
    maxMessageChunks: 3,
  },
};

function makeClient(
  onCall: (url: URL, init?: RequestInit) => Response,
): DiscordRestClient {
  const fetchImpl: FetchLike = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname.endsWith("/users/@me")) {
      return new Response(JSON.stringify({ id: "999", username: "agyis-bot", bot: true }), {
        status: 200,
      });
    }
    return onCall(url, init);
  };
  return new DiscordRestClient({
    token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
    fetchImpl,
    rateLimiterOptions: { sleep: async () => {} },
  });
}

describe("Write guards: chunking, embeds, uploads, spam & duplicate caps", () => {
  test("splits long Markdown while preserving code fences and enforcing maxChunks", () => {
    const codeLines = Array.from({ length: 60 }, (_, i) => `const line_${i} = "${"x".repeat(40)}";`).join("\n");
    const longMsg = `Intro summary.\n\n\`\`\`ts\n${codeLines}\n\`\`\`\n\nClosing notes.`;
    const chunks = chunkDiscordMessage(longMsg, 3, 2000);
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.length).toBeLessThanOrEqual(3);
    for (const c of chunks) {
      expect(c.length).toBeLessThanOrEqual(2000);
      // Balanced triple backticks in every chunk
      const fenceCount = (c.match(/```/g) ?? []).length;
      expect(fenceCount % 2).toBe(0);
    }

    expect(() => chunkDiscordMessage("a\n".repeat(4000), 2, 2000)).toThrow(WriteGuardError);
  });

  test("validates embeds and blocks outbound secrets and javascript: URLs", () => {
    const ok = validateOutboundEmbeds([
      {
        title: "Build Status",
        description: "All checks green",
        url: "https://example.com/build/42",
        color: 0x5865f2,
        footerText: "agyis-dc",
        fields: [{ name: "Branch", value: "main", inline: true }],
      },
    ]);
    expect(ok.length).toBe(1);
    expect(ok[0]?.footer?.text).toBe("agyis-dc");

    expect(() =>
      validateOutboundEmbeds([{ title: "Bad", url: "javascript:alert(1)" }]),
    ).toThrow(WriteGuardError);

    expect(() =>
      validateOutboundEmbeds([
        {
          title: "Secret leak",
          fields: [
            {
              name: "Token",
              value: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
            },
          ],
        },
      ]),
    ).toThrow(WriteGuardError);
  });

  test("blocks sensitive credential files, .dirtyroom, symlinks, root escapes, and embedded secrets on upload", () => {
    const root = makeTempDir();
    const outside = makeTempDir();

    const envFile = path.join(root, ".env");
    writeFileSync(envFile, "HELLO=world\n");
    expect(() =>
      prepareOutboundAttachments([envFile], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);

    const keyFile = path.join(root, "private.key");
    writeFileSync(keyFile, "not even a key");
    expect(() =>
      prepareOutboundAttachments([keyFile], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);

    const dirtyDir = path.join(root, ".dirtyroom");
    const safeFile = path.join(root, "report.txt");
    writeFileSync(safeFile, "Build passed cleanly.\n");
    const linkFile = path.join(root, "link.txt");
    symlinkSync(safeFile, linkFile);

    expect(() =>
      prepareOutboundAttachments([path.join(dirtyDir, "x.txt")], { maxUploadBytes: 1024 }),
    ).toThrow(WriteGuardError);
    expect(() =>
      prepareOutboundAttachments([linkFile], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);

    const outsideFile = path.join(outside, "report.txt");
    writeFileSync(outsideFile, "outside");
    expect(() =>
      prepareOutboundAttachments([outsideFile], {
        maxUploadBytes: 1024,
        allowedUploadRootDir: root,
        requireUploadRoot: true,
      }),
    ).toThrow(WriteGuardError);

    const secretTxt = path.join(root, "leak.txt");
    writeFileSync(secretTxt, "ghp_1234567890abcdefghij1234567890abcdef");
    expect(() =>
      prepareOutboundAttachments([secretTxt], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);

    const prepared = prepareOutboundAttachments([safeFile], {
      maxUploadBytes: 1024,
      allowedUploadRootDir: root,
      requireUploadRoot: true,
    });
    expect(prepared.length).toBe(1);
    expect(prepared[0]?.filename).toBe("report.txt");
  });

  test("enforces per-channel rate cap and duplicate suppression", () => {
    let clock = 100_000;
    const guard = new OutboundWriteGuard({ now: () => clock });
    const limits = { maxWritesPerMinute: 2, duplicateWindowSeconds: 60 };

    guard.assertAndRecordOutboundWrite(WRITE_CH, "post_reply", "hash1", limits);

    // Identical payload within 60s blocked
    expect(() =>
      guard.assertAndRecordOutboundWrite(WRITE_CH, "post_reply", "hash1", limits),
    ).toThrow(WriteGuardError);

    // Distinct payload succeeds (2nd write in minute)
    guard.assertAndRecordOutboundWrite(WRITE_CH, "post_reply", "hash2", limits);

    // 3rd write in same minute blocked by maxWritesPerMinute=2
    expect(() =>
      guard.assertAndRecordOutboundWrite(WRITE_CH, "post_reply", "hash3", limits),
    ).toThrow(WriteGuardError);

    // After 61s, window clears
    clock += 61_000;
    guard.assertAndRecordOutboundWrite(WRITE_CH, "post_reply", "hash1", limits);
  });
});

describe("Rich posting: multipart upload, chunking, editMessage, createThread", () => {
  test("posts chunked message with embeds + multipart upload, edits message, and creates thread", async () => {
    const dir = makeTempDir();
    const attachPath = path.join(dir, "summary.txt");
    writeFileSync(attachPath, "Release summary text\n");

    const requests: { method: string; path: string; isForm: boolean; bodyText?: string }[] = [];
    let msgCounter = 1;

    const client = makeClient((url, init) => {
      if (url.pathname.endsWith(`/channels/${WRITE_CH}`) && (init?.method ?? "GET") === "GET") {
        return new Response(JSON.stringify({ id: WRITE_CH, type: 0, guild_id: GUILD_ID, name: "updates" }), {
          status: 200,
        });
      }
      if (url.pathname.endsWith(`/channels/${FORUM_CH}`) && (init?.method ?? "GET") === "GET") {
        return new Response(JSON.stringify({ id: FORUM_CH, type: 15, guild_id: GUILD_ID, name: "forum" }), {
          status: 200,
        });
      }
      const isForm = init?.body instanceof FormData;
      requests.push({
        method: init?.method ?? "GET",
        path: url.pathname,
        isForm,
        ...(typeof init?.body === "string" ? { bodyText: init.body } : {}),
      });
      if (url.pathname.endsWith("/threads")) {
        return new Response(
          JSON.stringify({ id: "500000000000000001", type: 11, guild_id: GUILD_ID, parent_id: WRITE_CH, name: "Deploy Thread" }),
          { status: 200 },
        );
      }
      const id = `30000000000000000${msgCounter++}`;
      return new Response(
        JSON.stringify({
          id,
          channel_id: WRITE_CH,
          author: { id: "999", username: "agyis-bot", bot: true },
          content: "ok",
          timestamp: "2026-01-01T00:00:00Z",
          type: 0,
        }),
        { status: 200 },
      );
    });

    const longBody = `${"Line of release notes.\n".repeat(120)}`;
    const posted = await postReply(client, WRITE_POLICY, {
      channelId: WRITE_CH,
      content: longBody,
      splitLongMessages: true,
      embeds: [{ title: "v0.2.0", description: "Release complete" }],
      attachmentPaths: [attachPath],
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(posted.messages?.length).toBe(2);
    expect(requests[0]?.isForm).toBe(false);
    expect(requests[1]?.isForm).toBe(true); // Attachment attached to final chunk

    const edited = await editMessage(client, WRITE_POLICY, {
      channelId: WRITE_CH,
      messageId: MSG_ID,
      content: "Updated status: live",
      embeds: [{ title: "v0.2.0", description: "Live" }],
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(edited.dryRun).toBe(false);
    expect(requests[2]?.method).toBe("PATCH");

    const thread = await createThread(client, WRITE_POLICY, {
      channelId: WRITE_CH,
      name: "Deploy Thread",
      fromMessageId: MSG_ID,
      autoArchiveDuration: 1440,
      dryRun: false,
      runtimeWriteEnabled: true,
    });
    expect(thread.thread?.id).toBe("500000000000000001");
    expect(requests[3]?.path).toContain(`/messages/${MSG_ID}/threads`);

    // createThread rejects GUILD_FORUM channels
    await expect(
      createThread(client, WRITE_POLICY, {
        channelId: FORUM_CH,
        name: "Wrong channel type",
        dryRun: true,
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow("createForumPost");
  });
});

describe("MCP two-step preview -> confirmToken + write-audit.jsonl + policy CLI", () => {
  test("enforces single-use confirmToken bound to payload and writes 0600 write-audit.jsonl", async () => {
    const dir = makeTempDir();
    const auditLog = path.join(dir, "write-audit.jsonl");
    const guard = new OutboundWriteGuard();
    let postCount = 0;

    const client = makeClient((url, init) => {
      if (url.pathname.endsWith(`/channels/${WRITE_CH}`) && (init?.method ?? "GET") === "GET") {
        return new Response(JSON.stringify({ id: WRITE_CH, type: 0, guild_id: GUILD_ID, name: "updates" }), {
          status: 200,
        });
      }
      postCount += 1;
      return new Response(
        JSON.stringify({
          id: `40000000000000000${postCount}`,
          channel_id: WRITE_CH,
          author: { id: "999", username: "agyis-bot", bot: true },
          content: "Shipped!",
          timestamp: "2026-01-01T00:00:00Z",
          type: 0,
        }),
        { status: 200 },
      );
    });

    const ctx: McpRuntimeContext = {
      policy: WRITE_POLICY,
      policyExists: true,
      stagingDir: path.join(dir, "staging"),
      writeAuditLogPath: auditLog,
      writeGuard: guard,
      runtimeWriteEnabled: true,
      tokenSource: "keyring",
      getClient: () => client,
    };

    // 1. Live write without confirmToken fails closed
    const noToken = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: { channelId: WRITE_CH, content: "Shipped!", dryRun: false },
        },
      },
      ctx,
    );
    expect((noToken?.result as { isError?: boolean }).isError).toBe(true);
    expect(postCount).toBe(0);

    // 2. Dry-run preview mints confirmToken
    const previewResp = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: { channelId: WRITE_CH, content: "Shipped!", dryRun: true },
        },
      },
      ctx,
    );
    const previewBody = JSON.parse(
      (previewResp?.result as { content: { text: string }[] }).content[0]?.text ?? "{}",
    ) as { confirmToken?: string; dryRun?: boolean };
    expect(previewBody.dryRun).toBe(true);
    expect(typeof previewBody.confirmToken).toBe("string");

    // 3. Tampering with payload invalidates confirmToken
    const tampered = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: {
            channelId: WRITE_CH,
            content: "Tampered!",
            dryRun: false,
            confirmToken: previewBody.confirmToken,
          },
        },
      },
      ctx,
    );
    expect((tampered?.result as { isError?: boolean }).isError).toBe(true);
    expect(postCount).toBe(0);

    // 4. Exact confirmToken succeeds once
    const liveResp = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: {
            channelId: WRITE_CH,
            content: "Shipped!",
            dryRun: false,
            confirmToken: previewBody.confirmToken,
          },
        },
      },
      ctx,
    );
    expect((liveResp?.result as { isError?: boolean }).isError).toBeUndefined();
    expect(postCount).toBe(1);

    // 5. Replaying same confirmToken fails closed (single-use)
    const replay = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: {
            channelId: WRITE_CH,
            content: "Shipped!",
            dryRun: false,
            confirmToken: previewBody.confirmToken,
          },
        },
      },
      ctx,
    );
    expect((replay?.result as { isError?: boolean }).isError).toBe(true);
    expect(postCount).toBe(1);

    // 6. Verify 0600 write-audit.jsonl recorded all events without raw body content
    if (process.platform !== "win32") {
      expect(statSync(auditLog).mode & 0o777).toBe(0o600);
    }
    const lines = readFileSync(auditLog, "utf8").trim().split("\n");
    expect(lines.length).toBe(5);
    expect(lines.join("\n")).toContain('"schema":"audit.v2"');
    expect(lines.join("\n")).not.toContain("Shipped!");
  });

  test("supports policy set-write, allow-channel --note, list-approved, and check CLI", async () => {
    const dir = makeTempDir();
    const policyPath = path.join(dir, "policy.json");

    expect(await runCli(["policy", "init", "--policy", policyPath, "--json"])).toBe(0);
    expect(
      await runCli([
        "policy",
        "allow-channel",
        "--policy",
        policyPath,
        "--guild",
        GUILD_ID,
        "--channel",
        WRITE_CH,
        "--mode",
        "write_reply",
        "--note",
        "approved release channel",
        "--json",
      ]),
    ).toBe(0);

    // Check fails before set-write --enable
    expect(
      await runCli([
        "policy",
        "check",
        "--policy",
        policyPath,
        "--channel",
        WRITE_CH,
        "--mode",
        "write_reply",
        "--enable-write",
        "--json",
      ]),
    ).toBe(1);

    expect(
      await runCli(["policy", "set-write", "--policy", policyPath, "--enable", "--json"]),
    ).toBe(0);

    // Check passes after set-write --enable + --enable-write
    expect(
      await runCli([
        "policy",
        "check",
        "--policy",
        policyPath,
        "--channel",
        WRITE_CH,
        "--mode",
        "write_reply",
        "--enable-write",
        "--json",
      ]),
    ).toBe(0);

    expect(
      await runCli(["policy", "list-approved", "--policy", policyPath, "--write-only", "--json"]),
    ).toBe(0);

    const loaded = loadConnectorPolicy(policyPath);
    const approved = listApprovedChannels(loaded.policy, true);
    expect(approved.length).toBe(1);
    expect(approved[0]?.note).toBe("approved release channel");

    // Updating channel mode without --note preserves existing note
    expect(
      await runCli([
        "policy",
        "allow-channel",
        "--policy",
        policyPath,
        "--guild",
        GUILD_ID,
        "--channel",
        WRITE_CH,
        "--mode",
        "write_thread",
        "--json",
      ]),
    ).toBe(0);
    const updated = loadConnectorPolicy(policyPath);
    expect(updated.policy.guilds[GUILD_ID]?.channels[WRITE_CH]?.note).toBe(
      "approved release channel",
    );
  });
});

describe("W1+W2 delta security audit regressions", () => {
  test("blocks symlinked parent into .dirtyroom, .yaml secrets, .npmrc, and cumulative upload size", () => {
    const root = makeTempDir();
    const dirtyDir = path.join(root, ".dirtyroom");
    mkdirSync(dirtyDir, { recursive: true });
    writeFileSync(path.join(dirtyDir, "notes.txt"), "internal");
    const aliasDir = path.join(root, "innocent");
    symlinkSync(dirtyDir, aliasDir);

    expect(() =>
      prepareOutboundAttachments([path.join(aliasDir, "notes.txt")], { maxUploadBytes: 1024 }),
    ).toThrow(WriteGuardError);

    const yamlFile = path.join(root, "cfg.yaml");
    writeFileSync(
      yamlFile,
      "bot: MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123\n",
    );
    expect(() =>
      prepareOutboundAttachments([yamlFile], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);

    const npmrc = path.join(root, ".npmrc");
    writeFileSync(npmrc, "registry=https://registry.npmjs.org/\n");
    expect(() =>
      prepareOutboundAttachments([npmrc], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);

    const f1 = path.join(root, "a.txt");
    const f2 = path.join(root, "b.txt");
    writeFileSync(f1, "a".repeat(600));
    writeFileSync(f2, "b".repeat(600));
    expect(() =>
      prepareOutboundAttachments([f1, f2], { maxUploadBytes: 1024, allowedUploadRootDir: root }),
    ).toThrow(WriteGuardError);
  });

  test("guarantees chunkDiscordMessage <= 2000 chars on long fence headers, 1995-char lines, and 4-backtick fences", () => {
    const insideLongLine = `\`\`\`ts\n${"x".repeat(1995)}\n${"y".repeat(50)}\n\`\`\``;
    for (const c of chunkDiscordMessage(insideLongLine, 5, 2000)) {
      expect(c.length).toBeLessThanOrEqual(2000);
    }

    const nearBoundaryFence = `${"a".repeat(1990)}\n\`\`\`js\nconsole.log(1);\n\`\`\``;
    for (const c of chunkDiscordMessage(nearBoundaryFence, 5, 2000)) {
      expect(c.length).toBeLessThanOrEqual(2000);
    }

    const hugeHeader = `\`\`\`${"lang".repeat(600)}\nhello\n${"z".repeat(2500)}\n\`\`\``;
    const chunks = chunkDiscordMessage(hugeHeader, 5, 2000);
    expect(chunks.length).toBeGreaterThan(1);
    for (const c of chunks) {
      expect(c.length).toBeLessThanOrEqual(2000);
    }
  });

  test("validates embed timestamp (rejects tokens/invalid ISO) and rejects whitespace-only embeds", () => {
    expect(() =>
      validateOutboundEmbeds([
        {
          title: "ok",
          timestamp: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
        },
      ]),
    ).toThrow(WriteGuardError);

    expect(() => validateOutboundEmbeds([{ title: "   " }])).toThrow(WriteGuardError);

    const valid = validateOutboundEmbeds([
      { title: "ok", timestamp: "2026-12-24T17:30:00Z" },
    ]);
    expect(valid[0]?.timestamp).toBe("2026-12-24T17:30:00Z");
  });

  test("eliminates MCP attachment TOCTOU, rejects non-postable channels, counts chunk slots, does not retry POST 503, and logs read-only denials", async () => {
    const dir = makeTempDir();
    const uploadFile = path.join(dir, "note.txt");
    writeFileSync(uploadFile, "original version");
    const auditLog = path.join(dir, "write-audit.jsonl");
    const guard = new OutboundWriteGuard();

    let channelGets = 0;
    let postAttempts = 0;
    const client = makeClient((url, init) => {
      if (url.pathname.endsWith(`/channels/${WRITE_CH}`) && (init?.method ?? "GET") === "GET") {
        channelGets += 1;
        return new Response(JSON.stringify({ id: WRITE_CH, type: 0, guild_id: GUILD_ID }), { status: 200 });
      }
      if (url.pathname.endsWith(`/channels/${FORUM_CH}`) && (init?.method ?? "GET") === "GET") {
        return new Response(JSON.stringify({ id: FORUM_CH, type: 15, guild_id: GUILD_ID }), { status: 200 });
      }
      postAttempts += 1;
      return new Response(JSON.stringify({ message: "upstream 503" }), { status: 503 });
    });

    // Rejects GUILD_FORUM for postReply
    await expect(
      postReply(client, WRITE_POLICY, {
        channelId: FORUM_CH,
        content: "hi",
        dryRun: true,
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow("createForumPost");

    // POST does NOT retry on 503 (non-idempotent)
    await expect(
      postReply(client, WRITE_POLICY, {
        channelId: WRITE_CH,
        content: "no retry",
        dryRun: false,
        runtimeWriteEnabled: true,
      }),
    ).rejects.toThrow("503");
    expect(postAttempts).toBe(1);

    // MCP preview -> modify file on disk -> live confirm fails with CONFIRM_TOKEN_MISMATCH (single GET!)
    const ctx: McpRuntimeContext = {
      policy: WRITE_POLICY,
      policyExists: true,
      stagingDir: path.join(dir, "staging"),
      allowedUploadRootDir: dir,
      writeAuditLogPath: auditLog,
      writeGuard: guard,
      runtimeWriteEnabled: true,
      tokenSource: "keyring",
      getClient: () => client,
    };

    const preview = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: { channelId: WRITE_CH, content: "see file", attachmentPaths: [uploadFile], dryRun: true },
        },
      },
      ctx,
    );
    const token = (JSON.parse((preview?.result as { content: { text: string }[] }).content[0]?.text ?? "{}") as { confirmToken: string }).confirmToken;

    // Modify file on disk between preview and live call
    writeFileSync(uploadFile, "tampered content after preview");
    const getsBeforeLive = channelGets;
    const tamperedLive = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "discord_post_reply",
          arguments: {
            channelId: WRITE_CH,
            content: "see file",
            attachmentPaths: [uploadFile],
            dryRun: false,
            confirmToken: token,
          },
        },
      },
      ctx,
    );
    expect((tamperedLive?.result as { isError?: boolean }).isError).toBe(true);
    expect(channelGets - getsBeforeLive).toBe(1); // Single pass, no double GET

    // Read-only MCP denial logs outcome:"denied" to write-audit.jsonl
    await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "discord_post_reply", arguments: { channelId: WRITE_CH, content: "x" } },
      },
      { ...ctx, runtimeWriteEnabled: false },
    );
    const auditLines = readFileSync(auditLog, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { outcome: string });
    expect(auditLines.filter((r) => r.outcome === "denied").length).toBeGreaterThanOrEqual(2);
  });
});
