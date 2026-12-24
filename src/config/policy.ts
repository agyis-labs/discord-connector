// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { randomBytes } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import { DISCORD_CHANNEL_TYPES } from "../discord/types.ts";
import { isRecord, isValidSnowflake } from "../discord/validation.ts";
import {
  DEFAULT_DM_POLICY,
  evaluateDmUserAccess,
  inspectDmPreflight,
  parseDmPolicy,
  PolicyError,
  type DmAccessMatchedRule,
  type DmPolicyConfig,
} from "./dm-policy.ts";

export * from "./dm-policy.ts";

export type ChannelAccessMode =
  | "read"
  | "read_attachments"
  | "write_reply"
  | "write_thread";

const MODE_RANK: Readonly<Record<ChannelAccessMode, number>> = {
  read: 1,
  read_attachments: 2,
  write_reply: 3,
  write_thread: 4,
};

const THREAD_CHANNEL_TYPES: ReadonlySet<number> = new Set([
  DISCORD_CHANNEL_TYPES.ANNOUNCEMENT_THREAD,
  DISCORD_CHANNEL_TYPES.PUBLIC_THREAD,
  DISCORD_CHANNEL_TYPES.PRIVATE_THREAD,
]);

export interface ChannelPolicyEntry {
  readonly mode: ChannelAccessMode;
  readonly includeChildThreads: boolean;
  readonly note?: string | undefined;
}

export interface GuildPolicyEntry {
  readonly label?: string | undefined;
  readonly channels: Readonly<Record<string, ChannelPolicyEntry>>;
  readonly denyChannels: readonly string[];
}

export interface PolicyLimits {
  readonly maxMessagesPerCall: number;
  readonly maxPagesPerSync: number;
  readonly maxAttachmentBytes: number;
  readonly maxStagingTotalBytes: number;
  readonly stagingTtlHours: number;
  readonly blockExecutableAttachments: boolean;
  readonly maxWritesPerMinute: number;
  readonly duplicateWindowSeconds: number;
  readonly requireDryRunConfirmation: boolean;
  readonly maxUploadBytes: number;
  readonly maxMessageChunks: number;
}

export interface ConnectorPolicy {
  readonly schemaVersion: 1;
  readonly defaultAction: "deny";
  readonly allowWrite: boolean;
  readonly guilds: Readonly<Record<string, GuildPolicyEntry>>;
  readonly dms: DmPolicyConfig;
  readonly limits: PolicyLimits;
}

export const DEFAULT_POLICY_LIMITS: PolicyLimits = {
  maxMessagesPerCall: 200,
  maxPagesPerSync: 20,
  maxAttachmentBytes: 25 * 1024 * 1024, // 25 MiB
  maxStagingTotalBytes: 100 * 1024 * 1024, // 100 MiB
  stagingTtlHours: 24,
  blockExecutableAttachments: true,
  maxWritesPerMinute: 5,
  duplicateWindowSeconds: 60,
  requireDryRunConfirmation: true,
  maxUploadBytes: 10 * 1024 * 1024, // 10 MiB
  maxMessageChunks: 5,
};

export const DEFAULT_POLICY: ConnectorPolicy = {
  schemaVersion: 1,
  defaultAction: "deny",
  allowWrite: false,
  guilds: {},
  dms: DEFAULT_DM_POLICY,
  limits: DEFAULT_POLICY_LIMITS,
};

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === "ENOENT"
  );
}

function isChannelAccessMode(value: unknown): value is ChannelAccessMode {
  return (
    value === "read" ||
    value === "read_attachments" ||
    value === "write_reply" ||
    value === "write_thread"
  );
}

function positiveIntOrDefault(value: unknown, fallback: number, label: string, max: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > max) {
    throw new PolicyError("POLICY_INVALID", `limits.${label} must be an integer between 1 and ${max}.`);
  }
  return value;
}

export function parseConnectorPolicy(raw: unknown): ConnectorPolicy {
  if (!isRecord(raw)) {
    throw new PolicyError("POLICY_INVALID", "policy.json must be a JSON object.");
  }
  const version = raw["schemaVersion"] ?? 1;
  if (version !== 1) {
    throw new PolicyError("POLICY_INVALID", `Unsupported policy schemaVersion: ${String(version)}.`);
  }
  const defaultAction = raw["defaultAction"] ?? "deny";
  if (defaultAction !== "deny") {
    throw new PolicyError(
      "POLICY_INVALID",
      'policy.json defaultAction must be "deny" (fail-closed channel-scoped RBAC).',
    );
  }
  const allowWrite = raw["allowWrite"] ?? false;
  if (typeof allowWrite !== "boolean") {
    throw new PolicyError("POLICY_INVALID", "policy.json allowWrite must be a boolean.");
  }

  const guildsRaw = raw["guilds"] ?? {};
  if (!isRecord(guildsRaw)) {
    throw new PolicyError("POLICY_INVALID", "policy.json guilds must be an object keyed by guild ID.");
  }

  const guilds: Record<string, GuildPolicyEntry> = {};
  for (const [guildId, guildVal] of Object.entries(guildsRaw)) {
    if (!isValidSnowflake(guildId)) {
      throw new PolicyError("POLICY_INVALID", `Invalid guild snowflake in policy.json: ${guildId}.`);
    }
    if (!isRecord(guildVal)) {
      throw new PolicyError("POLICY_INVALID", `Guild policy for ${guildId} must be an object.`);
    }
    const label = typeof guildVal["label"] === "string" ? guildVal["label"] : undefined;
    const channelsRaw = guildVal["channels"] ?? {};
    if (!isRecord(channelsRaw)) {
      throw new PolicyError("POLICY_INVALID", `Guild ${guildId} channels must be an object.`);
    }
    const channels: Record<string, ChannelPolicyEntry> = {};
    for (const [channelId, chVal] of Object.entries(channelsRaw)) {
      if (!isValidSnowflake(channelId)) {
        throw new PolicyError("POLICY_INVALID", `Invalid channel snowflake in guild ${guildId}: ${channelId}.`);
      }
      if (!isRecord(chVal) || !isChannelAccessMode(chVal["mode"])) {
        throw new PolicyError(
          "POLICY_INVALID",
          `Channel ${channelId} must specify mode: read | read_attachments | write_reply | write_thread.`,
        );
      }
      const includeChildThreads =
        chVal["includeChildThreads"] === undefined ? true : chVal["includeChildThreads"];
      if (typeof includeChildThreads !== "boolean") {
        throw new PolicyError("POLICY_INVALID", `Channel ${channelId} includeChildThreads must be boolean.`);
      }
      const note = typeof chVal["note"] === "string" && chVal["note"].trim().length > 0
        ? chVal["note"].trim().slice(0, 200)
        : undefined;
      channels[channelId] = {
        mode: chVal["mode"],
        includeChildThreads,
        ...(note !== undefined ? { note } : {}),
      };
    }

    const denyRaw = guildVal["denyChannels"] ?? [];
    if (!Array.isArray(denyRaw)) {
      throw new PolicyError("POLICY_INVALID", `Guild ${guildId} denyChannels must be an array.`);
    }
    const denyChannels: string[] = [];
    for (const item of denyRaw) {
      if (typeof item !== "string" || !isValidSnowflake(item)) {
        throw new PolicyError("POLICY_INVALID", `Invalid denyChannels entry in guild ${guildId}.`);
      }
      denyChannels.push(item);
    }

    guilds[guildId] = {
      ...(label !== undefined ? { label } : {}),
      channels,
      denyChannels,
    };
  }

  const limitsRaw = raw["limits"] ?? {};
  if (!isRecord(limitsRaw)) {
    throw new PolicyError("POLICY_INVALID", "policy.json limits must be an object.");
  }
  const blockExecutableAttachments =
    limitsRaw["blockExecutableAttachments"] === undefined
      ? DEFAULT_POLICY_LIMITS.blockExecutableAttachments
      : limitsRaw["blockExecutableAttachments"];
  if (typeof blockExecutableAttachments !== "boolean") {
    throw new PolicyError("POLICY_INVALID", "limits.blockExecutableAttachments must be boolean.");
  }
  const requireDryRunConfirmation =
    limitsRaw["requireDryRunConfirmation"] === undefined
      ? DEFAULT_POLICY_LIMITS.requireDryRunConfirmation
      : limitsRaw["requireDryRunConfirmation"];
  if (typeof requireDryRunConfirmation !== "boolean") {
    throw new PolicyError("POLICY_INVALID", "limits.requireDryRunConfirmation must be boolean.");
  }

  const maxAttachmentBytes = positiveIntOrDefault(
    limitsRaw["maxAttachmentBytes"],
    DEFAULT_POLICY_LIMITS.maxAttachmentBytes,
    "maxAttachmentBytes",
    100 * 1024 * 1024,
  );
  const maxStagingTotalBytes = positiveIntOrDefault(
    limitsRaw["maxStagingTotalBytes"],
    DEFAULT_POLICY_LIMITS.maxStagingTotalBytes,
    "maxStagingTotalBytes",
    1024 * 1024 * 1024,
  );
  if (maxAttachmentBytes > maxStagingTotalBytes) {
    throw new PolicyError(
      "POLICY_INVALID",
      "limits.maxAttachmentBytes cannot exceed limits.maxStagingTotalBytes.",
    );
  }

  const limits: PolicyLimits = {
    maxMessagesPerCall: positiveIntOrDefault(
      limitsRaw["maxMessagesPerCall"],
      DEFAULT_POLICY_LIMITS.maxMessagesPerCall,
      "maxMessagesPerCall",
      2000,
    ),
    maxPagesPerSync: positiveIntOrDefault(
      limitsRaw["maxPagesPerSync"],
      DEFAULT_POLICY_LIMITS.maxPagesPerSync,
      "maxPagesPerSync",
      200,
    ),
    maxAttachmentBytes,
    maxStagingTotalBytes,
    stagingTtlHours: positiveIntOrDefault(
      limitsRaw["stagingTtlHours"],
      DEFAULT_POLICY_LIMITS.stagingTtlHours,
      "stagingTtlHours",
      720,
    ),
    blockExecutableAttachments,
    maxWritesPerMinute: positiveIntOrDefault(
      limitsRaw["maxWritesPerMinute"],
      DEFAULT_POLICY_LIMITS.maxWritesPerMinute,
      "maxWritesPerMinute",
      60,
    ),
    duplicateWindowSeconds: positiveIntOrDefault(
      limitsRaw["duplicateWindowSeconds"],
      DEFAULT_POLICY_LIMITS.duplicateWindowSeconds,
      "duplicateWindowSeconds",
      3600,
    ),
    requireDryRunConfirmation,
    maxUploadBytes: positiveIntOrDefault(
      limitsRaw["maxUploadBytes"],
      DEFAULT_POLICY_LIMITS.maxUploadBytes,
      "maxUploadBytes",
      25 * 1024 * 1024,
    ),
    maxMessageChunks: positiveIntOrDefault(
      limitsRaw["maxMessageChunks"],
      DEFAULT_POLICY_LIMITS.maxMessageChunks,
      "maxMessageChunks",
      10,
    ),
  };

  const dms = parseDmPolicy(raw["dms"]);

  return {
    schemaVersion: 1,
    defaultAction: "deny",
    allowWrite,
    guilds,
    dms,
    limits,
  };
}

export function loadConnectorPolicy(
  policyPath: string,
  options?: { readonly platform?: NodeJS.Platform | undefined },
): { readonly policy: ConnectorPolicy; readonly exists: boolean } {
  let stat;
  try {
    stat = lstatSync(policyPath);
  } catch (error) {
    if (isEnoent(error)) {
      return { policy: DEFAULT_POLICY, exists: false };
    }
    throw error;
  }

  if (stat.isSymbolicLink()) {
    throw new PolicyError("POLICY_SYMLINK", "Refusing to read policy.json through a symlink.");
  }
  if (!stat.isFile()) {
    throw new PolicyError("POLICY_INVALID_FILE", "policy.json must be a regular file.");
  }
  const platform = options?.platform ?? process.platform;
  if (platform !== "win32") {
    const dirStat = lstatSync(path.dirname(policyPath));
    if (dirStat.isSymbolicLink()) {
      throw new PolicyError("POLICY_SYMLINK", "Refusing to read policy.json from a symlinked directory.");
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new PolicyError(
        "POLICY_PERMISSIONS",
        `Insecure permissions on policy file (mode ${(stat.mode & 0o777).toString(8)}). Fix with: chmod 600 <policyPath>.`,
      );
    }
    if ((dirStat.mode & 0o077) !== 0) {
      throw new PolicyError(
        "POLICY_DIR_PERMISSIONS",
        `Insecure permissions on policy directory (mode ${(dirStat.mode & 0o777).toString(8)}). Fix with: chmod 700 <configDir>.`,
      );
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(policyPath, "utf8"));
  } catch (error) {
    throw new PolicyError(
      "POLICY_PARSE_ERROR",
      `Failed to parse policy.json: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  return { policy: parseConnectorPolicy(parsed), exists: true };
}

export function saveConnectorPolicy(policyPath: string, policy: ConnectorPolicy): void {
  const validated = parseConnectorPolicy(policy);
  const dir = path.dirname(policyPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirStat = lstatSync(dir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new PolicyError("POLICY_SYMLINK", "Refusing to write policy.json into a symlinked directory.");
  }
  if (process.platform !== "win32") {
    chmodSync(dir, 0o700);
  }

  try {
    const existing = lstatSync(policyPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new PolicyError("POLICY_SYMLINK", "Refusing to overwrite symlinked or non-regular policy.json.");
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  const tmpPath = `${policyPath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  writeFileSync(tmpPath, `${JSON.stringify(validated, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
  if (process.platform !== "win32") {
    chmodSync(tmpPath, 0o600);
  }
  renameSync(tmpPath, policyPath);
}

export interface ChannelAccessRequest {
  readonly guildId?: string | undefined;
  readonly channelId: string;
  readonly channelType?: number | undefined;
  readonly parentChannelId?: string | undefined;
  readonly recipientUserId?: string | undefined;
  readonly requiredMode: ChannelAccessMode;
  readonly runtimeWriteEnabled?: boolean | undefined;
}

export interface ChannelAccessDecision {
  readonly allowed: boolean;
  readonly reason: string;
  readonly effectiveMode?: ChannelAccessMode | undefined;
  readonly matchedRule?:
    | "denyChannels"
    | "channel"
    | "parentChannel"
    | "defaultDeny"
    | "writeGate"
    | DmAccessMatchedRule
    | "unsupportedChannelType"
    | undefined;
}

/**
 * Cheap local pre-flight check run BEFORE calling Discord REST GET /channels/{id}.
 * Prevents channel-existence oracles and 403 breaker exhaustion on closed write gates or denied channels.
 */
export function preflightChannelPolicyCheck(
  policy: ConnectorPolicy,
  req: Pick<ChannelAccessRequest, "channelId" | "requiredMode" | "runtimeWriteEnabled">,
): void {
  const isWriteRequest = req.requiredMode === "write_reply" || req.requiredMode === "write_thread";
  if (isWriteRequest) {
    if (!policy.allowWrite) {
      throw new PolicyError("POLICY_DENIED", "Write denied: policy.json allowWrite is false (read-first default).");
    }
    if (req.runtimeWriteEnabled !== true) {
      throw new PolicyError(
        "POLICY_DENIED",
        "Write denied: runtime opt-in missing (pass --enable-write or set DISCORD_CONNECTOR_ALLOW_WRITE=1).",
      );
    }
  }

  const allGuilds = Object.values(policy.guilds);
  let hasDirectEntry = false;
  let hasThreadCapableParent = false;

  for (const guild of allGuilds) {
    if (guild.denyChannels.includes(req.channelId)) {
      throw new PolicyError(
        "POLICY_DENIED",
        `Channel ${req.channelId} is explicitly denied by policy.json.`,
      );
    }
    const direct = guild.channels[req.channelId];
    if (direct !== undefined) {
      hasDirectEntry = true;
      if (MODE_RANK[direct.mode] < MODE_RANK[req.requiredMode]) {
        throw new PolicyError(
          "POLICY_DENIED",
          `Channel ${req.channelId} allows mode "${direct.mode}", but "${req.requiredMode}" is required.`,
        );
      }
    }
    for (const entry of Object.values(guild.channels)) {
      if (entry.includeChildThreads && MODE_RANK[entry.mode] >= MODE_RANK[req.requiredMode]) {
        hasThreadCapableParent = true;
      }
    }
  }

  const dmCheck = inspectDmPreflight(policy.dms, req.channelId, req.requiredMode);
  if (!hasDirectEntry && dmCheck.pinnedDeniedReason !== undefined) {
    throw new PolicyError("POLICY_DENIED", dmCheck.pinnedDeniedReason);
  }

  if (!hasDirectEntry && !hasThreadCapableParent && !dmCheck.eligible) {
    throw new PolicyError(
      "POLICY_DENIED",
      `Channel ${req.channelId} is not allowlisted in policy.json for mode "${req.requiredMode}" (defaultAction=deny).`,
    );
  }
}

export function evaluateChannelAccess(
  policy: ConnectorPolicy,
  req: ChannelAccessRequest,
): ChannelAccessDecision {
  if (req.channelType === DISCORD_CHANNEL_TYPES.GROUP_DM) {
    return {
      allowed: false,
      matchedRule: "unsupportedChannelType",
      reason: "Group DM channels (type 3) are not supported.",
    };
  }

  if (req.channelType === DISCORD_CHANNEL_TYPES.DM) {
    if (req.requiredMode === "write_thread") {
      return {
        allowed: false,
        matchedRule: "unsupportedChannelType",
        reason: "Threads are not supported in Discord DM channels.",
      };
    }
    if (req.recipientUserId === undefined) {
      return {
        allowed: false,
        matchedRule: "defaultDeny",
        reason: `DM channel ${req.channelId} is missing recipient metadata; refusing access.`,
      };
    }
    return evaluateDmUserAccess(policy, {
      userId: req.recipientUserId,
      channelId: req.channelId,
      requiredMode: req.requiredMode,
      runtimeWriteEnabled: req.runtimeWriteEnabled,
    });
  }

  const candidateGuilds: readonly GuildPolicyEntry[] =
    req.guildId !== undefined
      ? policy.guilds[req.guildId] !== undefined
        ? [policy.guilds[req.guildId]!]
        : []
      : Object.values(policy.guilds);

  for (const guild of candidateGuilds) {
    if (guild.denyChannels.includes(req.channelId)) {
      return {
        allowed: false,
        matchedRule: "denyChannels",
        reason: `Channel ${req.channelId} is explicitly denied by policy.json.`,
      };
    }
    if (req.parentChannelId !== undefined && guild.denyChannels.includes(req.parentChannelId)) {
      return {
        allowed: false,
        matchedRule: "denyChannels",
        reason: `Parent channel ${req.parentChannelId} is explicitly denied by policy.json.`,
      };
    }
  }

  let effectiveMode: ChannelAccessMode | undefined;
  let matchedRule: "channel" | "parentChannel" | undefined;

  // Pass 1: Direct channel match across candidate guilds takes precedence over parent inheritance.
  for (const guild of candidateGuilds) {
    const direct = guild.channels[req.channelId];
    if (direct !== undefined) {
      effectiveMode = direct.mode;
      matchedRule = "channel";
      break;
    }
  }

  // Pass 2: Parent inheritance ONLY applies to thread channels (types 10/11/12), never category children.
  const canInheritParent =
    req.parentChannelId !== undefined &&
    (req.channelType === undefined || THREAD_CHANNEL_TYPES.has(req.channelType));
  if (effectiveMode === undefined && canInheritParent && req.parentChannelId !== undefined) {
    for (const guild of candidateGuilds) {
      const parent = guild.channels[req.parentChannelId];
      if (parent !== undefined && parent.includeChildThreads) {
        effectiveMode = parent.mode;
        matchedRule = "parentChannel";
        break;
      }
    }
  }

  if (effectiveMode === undefined) {
    return {
      allowed: false,
      matchedRule: "defaultDeny",
      reason: `Channel ${req.channelId} is not allowlisted in policy.json (defaultAction=deny).`,
    };
  }

  const isWriteRequest = req.requiredMode === "write_reply" || req.requiredMode === "write_thread";
  if (isWriteRequest) {
    if (!policy.allowWrite) {
      return {
        allowed: false,
        effectiveMode,
        matchedRule: "writeGate",
        reason: "Write denied: policy.json allowWrite is false (read-first default).",
      };
    }
    if (req.runtimeWriteEnabled !== true) {
      return {
        allowed: false,
        effectiveMode,
        matchedRule: "writeGate",
        reason:
          "Write denied: runtime opt-in missing (pass --enable-write or set DISCORD_CONNECTOR_ALLOW_WRITE=1).",
      };
    }
  }

  if (MODE_RANK[effectiveMode] < MODE_RANK[req.requiredMode]) {
    return {
      allowed: false,
      effectiveMode,
      matchedRule,
      reason: `Channel ${req.channelId} allows mode "${effectiveMode}", but "${req.requiredMode}" is required.`,
    };
  }

  return {
    allowed: true,
    effectiveMode,
    matchedRule,
    reason: `Allowed via ${matchedRule} (${effectiveMode}).`,
  };
}

export function assertChannelAccess(policy: ConnectorPolicy, req: ChannelAccessRequest): ChannelAccessDecision {
  const decision = evaluateChannelAccess(policy, req);
  if (!decision.allowed) {
    throw new PolicyError("POLICY_DENIED", decision.reason);
  }
  return decision;
}

export interface ApprovedChannelRecord {
  readonly guildId: string;
  readonly guildLabel?: string | undefined;
  readonly channelId: string;
  readonly mode: ChannelAccessMode;
  readonly includeChildThreads: boolean;
  readonly note?: string | undefined;
}

export function listApprovedChannels(
  policy: ConnectorPolicy,
  writeOnly = false,
): readonly ApprovedChannelRecord[] {
  const out: ApprovedChannelRecord[] = [];
  for (const [guildId, guild] of Object.entries(policy.guilds)) {
    for (const [channelId, entry] of Object.entries(guild.channels)) {
      if (writeOnly && entry.mode !== "write_reply" && entry.mode !== "write_thread") {
        continue;
      }
      out.push({
        guildId,
        ...(guild.label !== undefined ? { guildLabel: guild.label } : {}),
        channelId,
        mode: entry.mode,
        includeChildThreads: entry.includeChildThreads,
        ...(entry.note !== undefined ? { note: entry.note } : {}),
      });
    }
  }
  return out;
}
