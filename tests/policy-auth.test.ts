// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  resolveBotToken,
  saveTokenToFile,
  SecretStoreError,
  storeTokenInKeyring,
  type KeyringCommandRunner,
} from "../src/auth/secret-store.ts";
import {
  DEFAULT_POLICY,
  evaluateChannelAccess,
  loadConnectorPolicy,
  PolicyError,
  saveConnectorPolicy,
  type ConnectorPolicy,
} from "../src/config/policy.ts";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "agyis-dc-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop();
    if (d !== undefined) rmSync(d, { recursive: true, force: true });
  }
});

describe("Channel-scoped RBAC policy", () => {
  const guildId = "100000000000000001";
  const forumId = "200000000000000001";
  const childThreadId = "200000000000000002";
  const deniedThreadId = "200000000000000003";
  const writeChannelId = "200000000000000004";

  const samplePolicy: ConnectorPolicy = {
    ...DEFAULT_POLICY,
    allowWrite: true,
    guilds: {
      [guildId]: {
        label: "test-guild",
        channels: {
          [forumId]: { mode: "read", includeChildThreads: true },
          [writeChannelId]: { mode: "write_reply", includeChildThreads: false },
        },
        denyChannels: [deniedThreadId],
      },
    },
  };

  test("enforces defaultAction=deny, parent forum inheritance, and winning denyChannels", () => {
    expect(
      evaluateChannelAccess(samplePolicy, {
        guildId,
        channelId: "999999999999999999",
        requiredMode: "read",
      }).allowed,
    ).toBe(false);

    const inherited = evaluateChannelAccess(samplePolicy, {
      guildId,
      channelId: childThreadId,
      parentChannelId: forumId,
      requiredMode: "read",
    });
    expect(inherited.allowed).toBe(true);
    expect(inherited.matchedRule).toBe("parentChannel");

    const denied = evaluateChannelAccess(samplePolicy, {
      guildId,
      channelId: deniedThreadId,
      parentChannelId: forumId,
      requiredMode: "read",
    });
    expect(denied.allowed).toBe(false);
    expect(denied.matchedRule).toBe("denyChannels");

    const attachDenied = evaluateChannelAccess(samplePolicy, {
      guildId,
      channelId: childThreadId,
      parentChannelId: forumId,
      requiredMode: "read_attachments",
    });
    expect(attachDenied.allowed).toBe(false);
  });

  test("enforces all three write gates", () => {
    // Missing runtimeWriteEnabled
    expect(
      evaluateChannelAccess(samplePolicy, {
        guildId,
        channelId: writeChannelId,
        requiredMode: "write_reply",
        runtimeWriteEnabled: false,
      }).allowed,
    ).toBe(false);

    // policy.allowWrite=false
    expect(
      evaluateChannelAccess(
        { ...samplePolicy, allowWrite: false },
        {
          guildId,
          channelId: writeChannelId,
          requiredMode: "write_reply",
          runtimeWriteEnabled: true,
        },
      ).allowed,
    ).toBe(false);

    // All three gates satisfied
    expect(
      evaluateChannelAccess(samplePolicy, {
        guildId,
        channelId: writeChannelId,
        requiredMode: "write_reply",
        runtimeWriteEnabled: true,
      }).allowed,
    ).toBe(true);

    // Channel mode insufficient for write_thread
    expect(
      evaluateChannelAccess(samplePolicy, {
        guildId,
        channelId: writeChannelId,
        requiredMode: "write_thread",
        runtimeWriteEnabled: true,
      }).allowed,
    ).toBe(false);
  });

  test("saves policy with 0600 permissions and rejects symlinks or group/world readable modes", () => {
    const dir = makeTempDir();
    const policyPath = path.join(dir, "policy.json");
    saveConnectorPolicy(policyPath, samplePolicy);

    const loaded = loadConnectorPolicy(policyPath);
    expect(loaded.exists).toBe(true);
    expect(loaded.policy.guilds[guildId]?.label).toBe("test-guild");

    if (process.platform !== "win32") {
      chmodSync(policyPath, 0o644);
      expect(() => loadConnectorPolicy(policyPath)).toThrow(PolicyError);
      chmodSync(policyPath, 0o600);
    }

    const linkPath = path.join(dir, "policy-link.json");
    symlinkSync(policyPath, linkPath);
    expect(() => loadConnectorPolicy(linkPath)).toThrow(PolicyError);
  });
});

describe("SecretStore precedence, stdin keyring, and 0600 file enforcement", () => {
  const tokenA = "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123";
  const tokenB = "OTg3NjU0MzIxMDk4NzY1NDMy.ZyXwVu.fedcba9876543210fedcba9876543210fedc";

  test("resolves keyring > 0600 file > DISCORD_BOT_TOKEN and passes secret via stdin only", () => {
    const dir = makeTempDir();
    const tokenFile = path.join(dir, "token");
    saveTokenToFile(tokenB, tokenFile);

    const calls: { cmd: string; args: readonly string[]; stdin?: string | undefined }[] = [];
    const fakeRunner: KeyringCommandRunner = (cmd, args, stdin) => {
      calls.push({ cmd, args, stdin });
      if (args.includes("lookup")) {
        return { ok: true, stdout: `${tokenA}\n`, stderr: "" };
      }
      return { ok: true, stdout: "", stderr: "" };
    };

    expect(storeTokenInKeyring(tokenA, { platform: "linux", commandRunner: fakeRunner })).toBe(true);
    expect(calls[0]?.args.join(" ")).not.toContain(tokenA);
    expect(calls[0]?.stdin).toBe(tokenA);

    const fromKeyring = resolveBotToken({
      tokenFilePath: tokenFile,
      platform: "linux",
      env: { DISCORD_BOT_TOKEN: "ignored_env_token_00000000000000000" },
      commandRunner: fakeRunner,
    });
    expect(fromKeyring).toEqual({ token: tokenA, source: "keyring" });

    const fromFile = resolveBotToken({
      tokenFilePath: tokenFile,
      disableKeyring: true,
      env: { DISCORD_BOT_TOKEN: "ignored_env_token_00000000000000000" },
    });
    expect(fromFile).toEqual({ token: tokenB, source: "file" });

    const fromEnv = resolveBotToken({
      tokenFilePath: path.join(dir, "missing"),
      disableKeyring: true,
      env: { DISCORD_BOT_TOKEN: tokenA },
    });
    expect(fromEnv).toEqual({ token: tokenA, source: "env" });
  });

  test("rejects world-readable and symlinked token files", () => {
    const dir = makeTempDir();
    const tokenFile = path.join(dir, "token");
    writeFileSync(tokenFile, `${tokenA}\n`, { mode: 0o600 });

    if (process.platform !== "win32") {
      chmodSync(tokenFile, 0o644);
      expect(() =>
        resolveBotToken({ tokenFilePath: tokenFile, disableKeyring: true, env: {} }),
      ).toThrow(SecretStoreError);
      chmodSync(tokenFile, 0o600);
    }

    const link = path.join(dir, "token-link");
    symlinkSync(tokenFile, link);
    expect(() =>
      resolveBotToken({ tokenFilePath: link, disableKeyring: true, env: {} }),
    ).toThrow(SecretStoreError);
  });
});
