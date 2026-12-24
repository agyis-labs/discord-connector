// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { DEFAULT_POLICY, PolicyError, type ConnectorPolicy } from "../src/config/policy.ts";
import {
  AttachmentSecurityError,
  inspectMagicBytes,
  sanitizeAttachmentFilename,
  stageAttachment,
} from "../src/discord/attachments.ts";
import { DiscordRestClient, type FetchLike } from "../src/discord/client.ts";

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "agyis-dc-attach-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop();
    if (d !== undefined) rmSync(d, { recursive: true, force: true });
  }
});

const PNG_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
const ELF_BYTES = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);

const GUILD_ID = "100000000000000001";
const READ_CH = "200000000000000001";
const ATTACH_CH = "200000000000000002";
const MSG_ID = "300000000000000001";
const ATT_ID = "400000000000000001";

const POLICY: ConnectorPolicy = {
  ...DEFAULT_POLICY,
  guilds: {
    [GUILD_ID]: {
      channels: {
        [READ_CH]: { mode: "read", includeChildThreads: true },
        [ATTACH_CH]: { mode: "read_attachments", includeChildThreads: true },
      },
      denyChannels: [],
    },
  },
  limits: {
    ...DEFAULT_POLICY.limits,
    maxAttachmentBytes: 64,
    maxStagingTotalBytes: 256,
  },
};

describe("Filename sanitization and magic-byte inspection", () => {
  test("sanitizes path traversal, bidi overrides, and Windows reserved names", () => {
    expect(sanitizeAttachmentFilename("../../etc/passwd")).toBe("passwd");
    expect(sanitizeAttachmentFilename("CON.txt")).toBe("file_CON.txt");
    expect(sanitizeAttachmentFilename("report\u202egnp.exe")).toBe("reportgnp.exe");
  });

  test("identifies PNG vs executable ELF/PE/shebang signatures", () => {
    expect(inspectMagicBytes(PNG_BYTES)).toEqual({ detectedType: "image/png", isExecutable: false });
    expect(inspectMagicBytes(ELF_BYTES)).toEqual({
      detectedType: "application/x-elf",
      isExecutable: true,
    });
    expect(inspectMagicBytes(new Uint8Array([0x4d, 0x5a, 0x90, 0x00])).isExecutable).toBe(true);
    expect(inspectMagicBytes(new TextEncoder().encode("#!/bin/sh\necho hi")).isExecutable).toBe(true);
  });
});

describe("Safe attachment staging pipeline", () => {
  test("refuses staging on read-only channel mode", async () => {
    const client = new DiscordRestClient({
      token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
      fetchImpl: async (input) => {
        if (String(input).endsWith("/users/@me")) {
          return new Response(JSON.stringify({ id: "999", username: "bot", bot: true }), { status: 200 });
        }
        return new Response(JSON.stringify({ id: READ_CH, type: 0, guild_id: GUILD_ID }), { status: 200 });
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    await expect(
      stageAttachment(client, POLICY, {
        channelId: READ_CH,
        messageId: MSG_ID,
        attachmentId: ATT_ID,
        stagingDir: makeTempDir(),
      }),
    ).rejects.toThrow(PolicyError);
  });

  test("refreshes expired URL, strips Authorization on CDN, blocks SSRF/executables/oversize, stages 0600 + browser ref", async () => {
    const expiredUrl = `https://cdn.discordapp.com/attachments/${ATTACH_CH}/${ATT_ID}/diagram.png?ex=1&is=1&hm=old`;
    const freshUrl = `https://cdn.discordapp.com/attachments/${ATTACH_CH}/${ATT_ID}/diagram.png?ex=ffffffff&is=1&hm=fresh`;
    let refreshCalled = false;

    const apiClient = new DiscordRestClient({
      token: "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123",
      fetchImpl: async (input) => {
        const u = String(input);
        if (u.endsWith("/users/@me")) {
          return new Response(JSON.stringify({ id: "999", username: "bot", bot: true }), { status: 200 });
        }
        if (u.endsWith(`/channels/${ATTACH_CH}`)) {
          return new Response(JSON.stringify({ id: ATTACH_CH, type: 0, guild_id: GUILD_ID }), { status: 200 });
        }
        if (u.endsWith("/attachments/refresh-urls")) {
          refreshCalled = true;
          return new Response(
            JSON.stringify({ refreshed_urls: [{ original: expiredUrl, refreshed: freshUrl }] }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            id: MSG_ID,
            channel_id: ATTACH_CH,
            author: { id: "1", username: "alice", bot: false },
            content: "here is a diagram",
            timestamp: "2026-01-01T00:00:00Z",
            attachments: [
              {
                id: ATT_ID,
                filename: "../diagram.png",
                size: PNG_BYTES.byteLength,
                url: expiredUrl,
                content_type: "image/png",
              },
            ],
          }),
          { status: 200 },
        );
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    const stagingDir = makeTempDir();
    const artifactDir = makeTempDir();
    let cdnAuthHeader: string | null = null;

    const goodCdnFetch: FetchLike = async (_url, init) => {
      const h = new Headers(init?.headers);
      cdnAuthHeader = h.get("authorization");
      return new Response(PNG_BYTES, { status: 200 });
    };

    const receipt = await stageAttachment(apiClient, POLICY, {
      channelId: ATTACH_CH,
      messageId: MSG_ID,
      attachmentId: ATT_ID,
      stagingDir,
      copyToBrowserRefArtifactDir: artifactDir,
      fetchImpl: goodCdnFetch,
    });

    expect(refreshCalled).toBe(true);
    expect(cdnAuthHeader).toBeNull();
    expect(receipt.refreshedUrl).toBe(true);
    expect(receipt.safeFilename).toBe("diagram.png");
    expect(existsSync(receipt.stagedPath)).toBe(true);
    expect(receipt.browserRefPath !== undefined && existsSync(receipt.browserRefPath)).toBe(true);
    if (process.platform !== "win32") {
      expect(statSync(receipt.stagedPath).mode & 0o777).toBe(0o600);
    }

    // Disguised ELF executable blocked
    await expect(
      stageAttachment(apiClient, POLICY, {
        channelId: ATTACH_CH,
        messageId: MSG_ID,
        attachmentId: ATT_ID,
        stagingDir,
        fetchImpl: async () => new Response(ELF_BYTES, { status: 200 }),
      }),
    ).rejects.toThrow(AttachmentSecurityError);

    // Off-host redirect blocked (SSRF defense)
    await expect(
      stageAttachment(apiClient, POLICY, {
        channelId: ATTACH_CH,
        messageId: MSG_ID,
        attachmentId: ATT_ID,
        stagingDir,
        fetchImpl: async () =>
          new Response(null, {
            status: 302,
            headers: { location: "https://evil.example.com/steal" },
          }),
      }),
    ).rejects.toThrow(AttachmentSecurityError);

    // Streaming size cap enforced even when Content-Length is missing
    await expect(
      stageAttachment(apiClient, POLICY, {
        channelId: ATTACH_CH,
        messageId: MSG_ID,
        attachmentId: ATT_ID,
        stagingDir,
        fetchImpl: async () => new Response(new Uint8Array(128), { status: 200 }),
      }),
    ).rejects.toThrow(AttachmentSecurityError);
  });
});
