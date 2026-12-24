// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

/**
 * Official Discord 64-bit bitwise permission flags.
 * Always use BigInt: bits >= 31 overflow signed 32-bit JS integers.
 */
export const DISCORD_PERMISSIONS = {
  ADMINISTRATOR: 1n << 3n,
  ADD_REACTIONS: 1n << 6n,
  VIEW_CHANNEL: 1n << 10n,
  SEND_MESSAGES: 1n << 11n,
  EMBED_LINKS: 1n << 14n,
  ATTACH_FILES: 1n << 15n,
  READ_MESSAGE_HISTORY: 1n << 16n,
  MANAGE_THREADS: 1n << 34n,
  CREATE_PUBLIC_THREADS: 1n << 35n,
  SEND_MESSAGES_IN_THREADS: 1n << 38n,
} as const;

export type PermissionProfileName =
  | "read"
  | "read-private-archives"
  | "reply"
  | "forum-write";

export interface PermissionProfile {
  readonly name: PermissionProfileName;
  readonly description: string;
  readonly bitmask: bigint;
  readonly bitmaskDecimal: string;
  readonly bitmaskHex: string;
  readonly flags: readonly (keyof typeof DISCORD_PERMISSIONS)[];
  readonly writeCapable: boolean;
  readonly warnings: readonly string[];
}

const READ_MASK =
  DISCORD_PERMISSIONS.VIEW_CHANNEL | DISCORD_PERMISSIONS.READ_MESSAGE_HISTORY;

const READ_PRIVATE_ARCHIVES_MASK =
  READ_MASK | DISCORD_PERMISSIONS.MANAGE_THREADS;

const REPLY_MASK =
  READ_MASK |
  DISCORD_PERMISSIONS.SEND_MESSAGES |
  DISCORD_PERMISSIONS.SEND_MESSAGES_IN_THREADS |
  DISCORD_PERMISSIONS.ADD_REACTIONS |
  DISCORD_PERMISSIONS.EMBED_LINKS;

const FORUM_WRITE_MASK =
  REPLY_MASK |
  DISCORD_PERMISSIONS.CREATE_PUBLIC_THREADS |
  DISCORD_PERMISSIONS.ATTACH_FILES;

export const PERMISSION_PROFILES: Readonly<Record<PermissionProfileName, PermissionProfile>> = {
  read: {
    name: "read",
    description: "Least-privilege read-only default (View Channel + Read Message History).",
    bitmask: READ_MASK,
    bitmaskDecimal: READ_MASK.toString(10),
    bitmaskHex: `0x${READ_MASK.toString(16)}`,
    flags: ["VIEW_CHANNEL", "READ_MESSAGE_HISTORY"],
    writeCapable: false,
    warnings: [
      "Enable Privileged Gateway Intent 'Message Content Intent' in the Discord Developer Portal (Bot tab) so REST message content, embeds, and attachments are not redacted.",
    ],
  },
  "read-private-archives": {
    name: "read-private-archives",
    description: "Read-only plus MANAGE_THREADS to list all private archived threads.",
    bitmask: READ_PRIVATE_ARCHIVES_MASK,
    bitmaskDecimal: READ_PRIVATE_ARCHIVES_MASK.toString(10),
    bitmaskHex: `0x${READ_PRIVATE_ARCHIVES_MASK.toString(16)}`,
    flags: ["VIEW_CHANNEL", "READ_MESSAGE_HISTORY", "MANAGE_THREADS"],
    writeCapable: true,
    warnings: [
      "Discord's MANAGE_THREADS flag also permits archiving/deleting threads on the server. Prefer the 'read' profile (66560) and joining private threads via users/@me/threads/archived/private whenever possible.",
      "Enable Privileged Gateway Intent 'Message Content Intent' in the Discord Developer Portal (Bot tab).",
    ],
  },
  reply: {
    name: "reply",
    description: "Opt-in reply profile (Read + Send Messages, Send in Threads, Add Reactions, Embed Links).",
    bitmask: REPLY_MASK,
    bitmaskDecimal: REPLY_MASK.toString(10),
    bitmaskHex: `0x${REPLY_MASK.toString(16)}`,
    flags: [
      "VIEW_CHANNEL",
      "READ_MESSAGE_HISTORY",
      "SEND_MESSAGES",
      "SEND_MESSAGES_IN_THREADS",
      "ADD_REACTIONS",
      "EMBED_LINKS",
    ],
    writeCapable: true,
    warnings: [
      "Write operations remain disabled locally unless policy.json sets allowWrite=true, the target channel mode allows writes, and runtime --enable-write / DISCORD_CONNECTOR_ALLOW_WRITE=1 is set.",
      "Enable Privileged Gateway Intent 'Message Content Intent' in the Discord Developer Portal (Bot tab).",
    ],
  },
  "forum-write": {
    name: "forum-write",
    description: "Opt-in forum post + attachment write profile (Reply + Create Public Threads + Attach Files).",
    bitmask: FORUM_WRITE_MASK,
    bitmaskDecimal: FORUM_WRITE_MASK.toString(10),
    bitmaskHex: `0x${FORUM_WRITE_MASK.toString(16)}`,
    flags: [
      "VIEW_CHANNEL",
      "READ_MESSAGE_HISTORY",
      "SEND_MESSAGES",
      "SEND_MESSAGES_IN_THREADS",
      "ADD_REACTIONS",
      "EMBED_LINKS",
      "CREATE_PUBLIC_THREADS",
      "ATTACH_FILES",
    ],
    writeCapable: true,
    warnings: [
      "Write operations remain disabled locally unless policy.json sets allowWrite=true, the target channel mode allows write_thread, and runtime --enable-write / DISCORD_CONNECTOR_ALLOW_WRITE=1 is set.",
      "Enable Privileged Gateway Intent 'Message Content Intent' in the Discord Developer Portal (Bot tab).",
    ],
  },
};

export function isPermissionProfileName(value: string): value is PermissionProfileName {
  return Object.prototype.hasOwnProperty.call(PERMISSION_PROFILES, value);
}

export function hasPermissionFlag(bitfield: bigint | string, flag: bigint): boolean {
  const numeric = typeof bitfield === "bigint" ? bitfield : BigInt(bitfield);
  return (numeric & flag) === flag;
}

export function hasAdministratorPermission(bitfield: bigint | string): boolean {
  return hasPermissionFlag(bitfield, DISCORD_PERMISSIONS.ADMINISTRATOR);
}

export interface InviteUrlResult {
  readonly clientId: string;
  readonly profile: PermissionProfileName;
  readonly permissions: string;
  readonly permissionsHex: string;
  readonly flags: readonly (keyof typeof DISCORD_PERMISSIONS)[];
  readonly url: string;
  readonly scopes: readonly string[];
  readonly warnings: readonly string[];
}

const SNOWFLAKE_RE = /^\d{15,22}$/;

export function buildBotInviteUrl(
  clientId: string,
  profileName: PermissionProfileName = "read",
  guildId?: string,
): InviteUrlResult {
  if (!SNOWFLAKE_RE.test(clientId)) {
    throw new Error("Invalid Discord application client_id: expected a 15-22 digit numeric snowflake.");
  }
  if (guildId !== undefined && !SNOWFLAKE_RE.test(guildId)) {
    throw new Error("Invalid Discord guild_id: expected a 15-22 digit numeric snowflake.");
  }

  const profile = PERMISSION_PROFILES[profileName];
  const scopes = ["bot", "applications.commands"] as const;
  const params = new URLSearchParams({
    client_id: clientId,
    permissions: profile.bitmaskDecimal,
    scope: scopes.join(" "),
  });
  if (guildId !== undefined) {
    params.set("guild_id", guildId);
    params.set("disable_guild_select", "true");
  }

  return {
    clientId,
    profile: profile.name,
    permissions: profile.bitmaskDecimal,
    permissionsHex: profile.bitmaskHex,
    flags: profile.flags,
    url: `https://discord.com/oauth2/authorize?${params.toString()}`,
    scopes,
    warnings: profile.warnings,
  };
}
