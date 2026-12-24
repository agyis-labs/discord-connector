// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { createHash, timingSafeEqual } from "node:crypto";

import { isRecord, isValidSnowflake } from "../discord/validation.ts";

export class PolicyError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "PolicyError";
    this.code = code;
  }
}

export type DmAccessMode = "read" | "read_attachments" | "write_reply";

export type DmOptInPolicy = "operator_approval" | "invite_code" | "manual_only";

export const DM_MODE_RANK: Readonly<Record<DmAccessMode, number>> = {
  read: 1,
  read_attachments: 2,
  write_reply: 3,
};

export interface DmUserPolicyEntry {
  readonly mode: DmAccessMode;
  readonly channelId?: string | undefined;
  readonly label?: string | undefined;
  readonly note?: string | undefined;
  readonly optedInAt?: string | undefined;
}

export interface DmPolicyConfig {
  readonly enabled: boolean;
  readonly optInMode: DmOptInPolicy;
  readonly defaultApprovedMode: DmAccessMode;
  readonly inviteCodeSha256?: string | undefined;
  readonly users: Readonly<Record<string, DmUserPolicyEntry>>;
  readonly denyUsers: readonly string[];
}

export const DEFAULT_DM_POLICY: DmPolicyConfig = {
  enabled: false,
  optInMode: "operator_approval",
  defaultApprovedMode: "read",
  users: {},
  denyUsers: [],
};

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const ISO8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;

export function isDmAccessMode(value: unknown): value is DmAccessMode {
  return value === "read" || value === "read_attachments" || value === "write_reply";
}

export function isDmOptInPolicy(value: unknown): value is DmOptInPolicy {
  return value === "operator_approval" || value === "invite_code" || value === "manual_only";
}

export function parseDmPolicy(raw: unknown): DmPolicyConfig {
  if (raw === undefined) {
    return DEFAULT_DM_POLICY;
  }
  if (!isRecord(raw)) {
    throw new PolicyError("POLICY_INVALID", "policy.json dms must be an object.");
  }

  const enabled = raw["enabled"] ?? false;
  if (typeof enabled !== "boolean") {
    throw new PolicyError("POLICY_INVALID", "policy.json dms.enabled must be a boolean.");
  }

  const optInModeRaw = raw["optInMode"] ?? "operator_approval";
  if (!isDmOptInPolicy(optInModeRaw)) {
    throw new PolicyError(
      "POLICY_INVALID",
      "policy.json dms.optInMode must be operator_approval | invite_code | manual_only.",
    );
  }

  const defaultApprovedModeRaw = raw["defaultApprovedMode"] ?? "read";
  if (!isDmAccessMode(defaultApprovedModeRaw)) {
    throw new PolicyError(
      "POLICY_INVALID",
      "policy.json dms.defaultApprovedMode must be read | read_attachments | write_reply.",
    );
  }

  let inviteCodeSha256: string | undefined;
  if (raw["inviteCodeSha256"] !== undefined) {
    if (typeof raw["inviteCodeSha256"] !== "string" || !SHA256_HEX_RE.test(raw["inviteCodeSha256"].trim())) {
      throw new PolicyError(
        "POLICY_INVALID",
        "policy.json dms.inviteCodeSha256 must be a 64-character hex SHA-256 digest.",
      );
    }
    inviteCodeSha256 = raw["inviteCodeSha256"].trim().toLowerCase();
  }

  const usersRaw = raw["users"] ?? {};
  if (!isRecord(usersRaw)) {
    throw new PolicyError("POLICY_INVALID", "policy.json dms.users must be an object keyed by user ID.");
  }

  const users: Record<string, DmUserPolicyEntry> = {};
  for (const [userId, userVal] of Object.entries(usersRaw)) {
    if (!isValidSnowflake(userId)) {
      throw new PolicyError("POLICY_INVALID", `Invalid DM user snowflake in policy.json: ${userId}.`);
    }
    if (!isRecord(userVal) || !isDmAccessMode(userVal["mode"])) {
      throw new PolicyError(
        "POLICY_INVALID",
        `DM user ${userId} must specify mode: read | read_attachments | write_reply.`,
      );
    }

    let channelId: string | undefined;
    if (userVal["channelId"] !== undefined) {
      if (typeof userVal["channelId"] !== "string" || !isValidSnowflake(userVal["channelId"])) {
        throw new PolicyError("POLICY_INVALID", `Invalid DM channelId snowflake for user ${userId}.`);
      }
      channelId = userVal["channelId"];
    }

    const label =
      typeof userVal["label"] === "string" && userVal["label"].trim().length > 0
        ? userVal["label"].trim().slice(0, 80)
        : undefined;
    const note =
      typeof userVal["note"] === "string" && userVal["note"].trim().length > 0
        ? userVal["note"].trim().slice(0, 200)
        : undefined;

    let optedInAt: string | undefined;
    if (userVal["optedInAt"] !== undefined) {
      if (
        typeof userVal["optedInAt"] !== "string" ||
        !ISO8601_RE.test(userVal["optedInAt"]) ||
        !Number.isFinite(Date.parse(userVal["optedInAt"]))
      ) {
        throw new PolicyError("POLICY_INVALID", `Invalid optedInAt ISO8601 timestamp for DM user ${userId}.`);
      }
      optedInAt = userVal["optedInAt"];
    }

    users[userId] = {
      mode: userVal["mode"],
      ...(channelId !== undefined ? { channelId } : {}),
      ...(label !== undefined ? { label } : {}),
      ...(note !== undefined ? { note } : {}),
      ...(optedInAt !== undefined ? { optedInAt } : {}),
    };
  }

  const denyRaw = raw["denyUsers"] ?? [];
  if (!Array.isArray(denyRaw)) {
    throw new PolicyError("POLICY_INVALID", "policy.json dms.denyUsers must be an array.");
  }
  const denySet = new Set<string>();
  for (const item of denyRaw) {
    if (typeof item !== "string" || !isValidSnowflake(item)) {
      throw new PolicyError("POLICY_INVALID", "Invalid dms.denyUsers entry: expected user snowflake.");
    }
    denySet.add(item);
  }

  return {
    enabled,
    optInMode: optInModeRaw,
    defaultApprovedMode: defaultApprovedModeRaw,
    ...(inviteCodeSha256 !== undefined ? { inviteCodeSha256 } : {}),
    users,
    denyUsers: [...denySet],
  };
}

export interface DmUserAccessRequest {
  readonly userId: string;
  readonly channelId?: string | undefined;
  readonly requiredMode: DmAccessMode;
  readonly runtimeWriteEnabled?: boolean | undefined;
}

export type DmAccessMatchedRule =
  | "dmDisabled"
  | "denyUsers"
  | "dmUser"
  | "dmChannelMismatch"
  | "defaultDeny"
  | "writeGate";

export interface DmUserAccessDecision {
  readonly allowed: boolean;
  readonly reason: string;
  readonly effectiveMode?: DmAccessMode | undefined;
  readonly matchedRule: DmAccessMatchedRule;
}

export function evaluateDmUserAccess(
  policy: { readonly allowWrite: boolean; readonly dms: DmPolicyConfig },
  req: DmUserAccessRequest,
): DmUserAccessDecision {
  if (!policy.dms.enabled) {
    return {
      allowed: false,
      matchedRule: "dmDisabled",
      reason: "DM access denied: policy.json dms.enabled is false (fail-closed default).",
    };
  }
  if (policy.dms.denyUsers.includes(req.userId)) {
    return {
      allowed: false,
      matchedRule: "denyUsers",
      reason: `DM user ${req.userId} is explicitly denied by policy.json.`,
    };
  }

  const entry = policy.dms.users[req.userId];
  if (entry === undefined) {
    return {
      allowed: false,
      matchedRule: "defaultDeny",
      reason: `DM user ${req.userId} is not allowlisted in policy.json (defaultAction=deny).`,
    };
  }

  if (req.channelId !== undefined && entry.channelId !== undefined && entry.channelId !== req.channelId) {
    return {
      allowed: false,
      effectiveMode: entry.mode,
      matchedRule: "dmChannelMismatch",
      reason: `DM channel ${req.channelId} does not match pinned DM channel ${entry.channelId} for user ${req.userId}.`,
    };
  }

  if (req.requiredMode === "write_reply") {
    if (!policy.allowWrite) {
      return {
        allowed: false,
        effectiveMode: entry.mode,
        matchedRule: "writeGate",
        reason: "Write denied: policy.json allowWrite is false (read-first default).",
      };
    }
    if (req.runtimeWriteEnabled !== true) {
      return {
        allowed: false,
        effectiveMode: entry.mode,
        matchedRule: "writeGate",
        reason:
          "Write denied: runtime opt-in missing (pass --enable-write or set DISCORD_CONNECTOR_ALLOW_WRITE=1).",
      };
    }
  }

  if (DM_MODE_RANK[entry.mode] < DM_MODE_RANK[req.requiredMode]) {
    return {
      allowed: false,
      effectiveMode: entry.mode,
      matchedRule: "dmUser",
      reason: `DM user ${req.userId} allows mode "${entry.mode}", but "${req.requiredMode}" is required.`,
    };
  }

  return {
    allowed: true,
    effectiveMode: entry.mode,
    matchedRule: "dmUser",
    reason: `Allowed DM via user policy (${entry.mode}).`,
  };
}

export function assertDmUserAccess(
  policy: { readonly allowWrite: boolean; readonly dms: DmPolicyConfig },
  req: DmUserAccessRequest,
): DmUserAccessDecision {
  const decision = evaluateDmUserAccess(policy, req);
  if (!decision.allowed) {
    throw new PolicyError("POLICY_DENIED", decision.reason);
  }
  return decision;
}

export interface DmPreflightInspection {
  readonly eligible: boolean;
  readonly pinnedDeniedReason?: string | undefined;
}

export function inspectDmPreflight(
  dms: DmPolicyConfig,
  channelId: string,
  requiredMode: DmAccessMode | "write_thread",
): DmPreflightInspection {
  if (!dms.enabled || requiredMode === "write_thread") {
    return { eligible: false };
  }

  let hasUnpinnedEligible = false;
  for (const [userId, entry] of Object.entries(dms.users)) {
    const isDenied = dms.denyUsers.includes(userId);
    if (entry.channelId === channelId) {
      if (isDenied) {
        return {
          eligible: false,
          pinnedDeniedReason: `DM user ${userId} for channel ${channelId} is explicitly denied by policy.json.`,
        };
      }
      if (DM_MODE_RANK[entry.mode] < DM_MODE_RANK[requiredMode]) {
        return {
          eligible: false,
          pinnedDeniedReason: `DM user ${userId} allows mode "${entry.mode}", but "${requiredMode}" is required.`,
        };
      }
      return { eligible: true };
    }
    if (!isDenied && entry.channelId === undefined && DM_MODE_RANK[entry.mode] >= DM_MODE_RANK[requiredMode]) {
      hasUnpinnedEligible = true;
    }
  }

  return { eligible: hasUnpinnedEligible };
}

export interface ApprovedDmUserRecord {
  readonly userId: string;
  readonly mode: DmAccessMode;
  readonly channelId?: string | undefined;
  readonly label?: string | undefined;
  readonly note?: string | undefined;
  readonly optedInAt?: string | undefined;
}

export function hashDmInviteCode(code: string): string {
  const trimmed = code.trim();
  if (trimmed.length === 0) {
    throw new PolicyError("POLICY_INVALID", "DM invite code must be non-empty.");
  }
  return createHash("sha256").update(trimmed, "utf8").digest("hex");
}

export function verifyDmInviteCode(candidate: string, expectedSha256: string | undefined): boolean {
  if (expectedSha256 === undefined || !SHA256_HEX_RE.test(expectedSha256)) {
    return false;
  }
  const trimmed = candidate.trim();
  if (trimmed.length === 0) return false;
  const actual = Buffer.from(createHash("sha256").update(trimmed, "utf8").digest("hex"), "utf8");
  const expected = Buffer.from(expectedSha256.toLowerCase(), "utf8");
  if (actual.byteLength !== expected.byteLength) return false;
  return timingSafeEqual(actual, expected);
}

export function listApprovedDmUsers(
  dms: DmPolicyConfig,
  writeOnly = false,
): readonly ApprovedDmUserRecord[] {
  const denySet = new Set(dms.denyUsers);
  const out: ApprovedDmUserRecord[] = [];
  for (const [userId, entry] of Object.entries(dms.users)) {
    if (denySet.has(userId)) continue;
    if (writeOnly && entry.mode !== "write_reply") continue;
    out.push({
      userId,
      mode: entry.mode,
      ...(entry.channelId !== undefined ? { channelId: entry.channelId } : {}),
      ...(entry.label !== undefined ? { label: entry.label } : {}),
      ...(entry.note !== undefined ? { note: entry.note } : {}),
      ...(entry.optedInAt !== undefined ? { optedInAt: entry.optedInAt } : {}),
    });
  }
  return out;
}
