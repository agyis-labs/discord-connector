// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";

import {
  DEFAULT_DM_POLICY,
  DEFAULT_POLICY,
  evaluateChannelAccess,
  evaluateDmUserAccess,
  listApprovedDmUsers,
  parseConnectorPolicy,
  PolicyError,
  preflightChannelPolicyCheck,
  type ConnectorPolicy,
} from "../src/config/policy.ts";
import { DISCORD_CHANNEL_TYPES } from "../src/discord/types.ts";

const GUILD_ID = "100000000000000001";
const USER_ALICE = "300000000000000001";
const USER_BOB = "300000000000000002";
const USER_DENIED = "300000000000000003";
const DM_CH_ALICE = "400000000000000001";
const DM_CH_OTHER = "400000000000000099";

describe("DM Policy RBAC & Fail-Closed Isolation", () => {
  test("legacy policy.json without dms section parses cleanly with fail-closed defaults", () => {
    const parsed = parseConnectorPolicy({
      schemaVersion: 1,
      defaultAction: "deny",
      allowWrite: false,
      guilds: {},
    });
    expect(parsed.dms).toEqual(DEFAULT_DM_POLICY);
    expect(parsed.dms.enabled).toBe(false);
    expect(parsed.dms.optInMode).toBe("operator_approval");
    expect(parsed.dms.defaultApprovedMode).toBe("read");
    expect(Object.keys(parsed.dms.users)).toHaveLength(0);
  });

  test("validates DM policy fields, snowflakes, inviteCodeSha256, and optedInAt", () => {
    const sha = "A".repeat(64);
    const parsed = parseConnectorPolicy({
      schemaVersion: 1,
      defaultAction: "deny",
      allowWrite: true,
      guilds: {},
      dms: {
        enabled: true,
        optInMode: "invite_code",
        defaultApprovedMode: "read_attachments",
        inviteCodeSha256: sha,
        users: {
          [USER_ALICE]: {
            mode: "write_reply",
            channelId: DM_CH_ALICE,
            label: "alice",
            note: "opted in",
            optedInAt: "2026-12-25T00:00:00Z",
          },
        },
        denyUsers: [USER_DENIED, USER_DENIED],
      },
    });
    expect(parsed.dms.inviteCodeSha256).toBe("a".repeat(64));
    expect(parsed.dms.denyUsers).toEqual([USER_DENIED]);
    expect(parsed.dms.users[USER_ALICE]?.channelId).toBe(DM_CH_ALICE);

    // Reject plaintext invite code (not 64-char hex SHA-256)
    expect(() =>
      parseConnectorPolicy({
        dms: { enabled: true, inviteCodeSha256: "not-a-sha256-digest" },
      }),
    ).toThrow(PolicyError);

    // Reject write_thread in DM user mode
    expect(() =>
      parseConnectorPolicy({
        dms: {
          enabled: true,
          users: { [USER_ALICE]: { mode: "write_thread" } },
        },
      }),
    ).toThrow(PolicyError);

    // Reject invalid user snowflake
    expect(() =>
      parseConnectorPolicy({
        dms: {
          enabled: true,
          users: { "bad-user": { mode: "read" } },
        },
      }),
    ).toThrow(PolicyError);
  });

  test("enforces dms.enabled, denyUsers precedence, pinned channelId match, and triple write gate", () => {
    const base: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      allowWrite: false,
      dms: {
        enabled: false,
        optInMode: "operator_approval",
        defaultApprovedMode: "read",
        users: {
          [USER_ALICE]: { mode: "write_reply", channelId: DM_CH_ALICE },
          [USER_BOB]: { mode: "read" },
          [USER_DENIED]: { mode: "write_reply" },
        },
        denyUsers: [USER_DENIED],
      },
    };

    // dms.enabled=false blocks everyone
    const disabled = evaluateDmUserAccess(base, { userId: USER_ALICE, requiredMode: "read" });
    expect(disabled.allowed).toBe(false);
    expect(disabled.matchedRule).toBe("dmDisabled");

    const enabled: ConnectorPolicy = {
      ...base,
      dms: { ...base.dms, enabled: true },
    };

    // denyUsers always overrides users entry
    const denied = evaluateDmUserAccess(enabled, { userId: USER_DENIED, requiredMode: "read" });
    expect(denied.allowed).toBe(false);
    expect(denied.matchedRule).toBe("denyUsers");
    expect(listApprovedDmUsers(enabled.dms).map((u) => u.userId)).toEqual([USER_ALICE, USER_BOB]);

    // Pinned DM channel mismatch is blocked
    const mismatch = evaluateDmUserAccess(enabled, {
      userId: USER_ALICE,
      channelId: DM_CH_OTHER,
      requiredMode: "read",
    });
    expect(mismatch.allowed).toBe(false);
    expect(mismatch.matchedRule).toBe("dmChannelMismatch");

    // Mode rank enforcement
    const insufficient = evaluateDmUserAccess(enabled, {
      userId: USER_BOB,
      requiredMode: "read_attachments",
    });
    expect(insufficient.allowed).toBe(false);

    // Triple write gate: allowWrite=false fails
    const gate1 = evaluateDmUserAccess(enabled, {
      userId: USER_ALICE,
      requiredMode: "write_reply",
      runtimeWriteEnabled: true,
    });
    expect(gate1.allowed).toBe(false);
    expect(gate1.matchedRule).toBe("writeGate");

    // Triple write gate: runtimeWriteEnabled=false fails
    const allowWritePolicy: ConnectorPolicy = { ...enabled, allowWrite: true };
    const gate2 = evaluateDmUserAccess(allowWritePolicy, {
      userId: USER_ALICE,
      requiredMode: "write_reply",
      runtimeWriteEnabled: false,
    });
    expect(gate2.allowed).toBe(false);
    expect(gate2.matchedRule).toBe("writeGate");

    // All three gates open -> allowed
    const ok = evaluateDmUserAccess(allowWritePolicy, {
      userId: USER_ALICE,
      channelId: DM_CH_ALICE,
      requiredMode: "write_reply",
      runtimeWriteEnabled: true,
    });
    expect(ok.allowed).toBe(true);
    expect(ok.matchedRule).toBe("dmUser");
  });

  test("DM channels (type 1) NEVER bypass via policy.guilds and Group DMs (type 3) are rejected", () => {
    // Even if someone erroneously places a DM channel ID inside policy.guilds, type=1 MUST evaluate policy.dms only.
    const policyWithGuildHack: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      allowWrite: true,
      guilds: {
        [GUILD_ID]: {
          channels: {
            [DM_CH_ALICE]: { mode: "write_reply", includeChildThreads: true },
          },
          denyChannels: [],
        },
      },
      dms: DEFAULT_DM_POLICY, // dms.enabled = false
    };

    const dmDecision = evaluateChannelAccess(policyWithGuildHack, {
      channelId: DM_CH_ALICE,
      channelType: DISCORD_CHANNEL_TYPES.DM,
      recipientUserId: USER_ALICE,
      requiredMode: "read",
    });
    expect(dmDecision.allowed).toBe(false);
    expect(dmDecision.matchedRule).toBe("dmDisabled");

    // Missing recipientUserId on DM channel fails closed even when dms.enabled=true
    const dmEnabledPolicy: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      allowWrite: true,
      dms: {
        ...DEFAULT_DM_POLICY,
        enabled: true,
        users: { [USER_ALICE]: { mode: "write_reply", channelId: DM_CH_ALICE } },
      },
    };
    const missingRecipient = evaluateChannelAccess(dmEnabledPolicy, {
      channelId: DM_CH_ALICE,
      channelType: DISCORD_CHANNEL_TYPES.DM,
      requiredMode: "read",
    });
    expect(missingRecipient.allowed).toBe(false);

    // write_thread on DM is unsupported
    const dmThread = evaluateChannelAccess(dmEnabledPolicy, {
      channelId: DM_CH_ALICE,
      channelType: DISCORD_CHANNEL_TYPES.DM,
      recipientUserId: USER_ALICE,
      requiredMode: "write_thread",
      runtimeWriteEnabled: true,
    });
    expect(dmThread.allowed).toBe(false);
    expect(dmThread.matchedRule).toBe("unsupportedChannelType");

    // Group DM (type 3) is rejected
    const groupDm = evaluateChannelAccess(dmEnabledPolicy, {
      channelId: DM_CH_ALICE,
      channelType: DISCORD_CHANNEL_TYPES.GROUP_DM,
      recipientUserId: USER_ALICE,
      requiredMode: "read",
    });
    expect(groupDm.allowed).toBe(false);
    expect(groupDm.matchedRule).toBe("unsupportedChannelType");
  });

  test("preflightChannelPolicyCheck enforces pinned DM mode and permits eligible DM channels", () => {
    const policy: ConnectorPolicy = {
      ...DEFAULT_POLICY,
      allowWrite: true,
      dms: {
        ...DEFAULT_DM_POLICY,
        enabled: true,
        users: {
          [USER_ALICE]: { mode: "read", channelId: DM_CH_ALICE },
          [USER_BOB]: { mode: "write_reply" },
        },
      },
    };

    // Pinned DM channel with mode=read must fail preflight for write_reply even though Bob is unpinned write_reply
    expect(() =>
      preflightChannelPolicyCheck(policy, {
        channelId: DM_CH_ALICE,
        requiredMode: "write_reply",
        runtimeWriteEnabled: true,
      }),
    ).toThrow(PolicyError);

    // Pinned DM channel passes preflight for read
    expect(() =>
      preflightChannelPolicyCheck(policy, {
        channelId: DM_CH_ALICE,
        requiredMode: "read",
      }),
    ).not.toThrow();

    // Unpinned channel passes preflight for write_reply because Bob is unpinned write_reply (actual recipient checked post-GET)
    expect(() =>
      preflightChannelPolicyCheck(policy, {
        channelId: DM_CH_OTHER,
        requiredMode: "write_reply",
        runtimeWriteEnabled: true,
      }),
    ).not.toThrow();
  });
});
