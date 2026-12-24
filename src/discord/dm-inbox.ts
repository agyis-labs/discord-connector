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

import { redactText } from "../security/redaction.ts";
import { isRecord, isValidSnowflake } from "./validation.ts";

export type DmInboxStatus = "pending" | "approved" | "rejected" | "opted_out";

export interface DmInboxEntry {
  readonly userId: string;
  readonly username?: string | undefined;
  readonly globalName?: string | undefined;
  readonly channelId?: string | undefined;
  readonly status: DmInboxStatus;
  readonly firstSeenAt: string;
  readonly updatedAt: string;
  readonly optedInAt?: string | undefined;
  readonly lastMessageId?: string | undefined;
  readonly lastMessageAt?: string | undefined;
  readonly lastReadMessageId?: string | undefined;
  readonly unreadCount: number;
  readonly requestNote?: string | undefined;
}

export interface DmInboxState {
  readonly schemaVersion: 1;
  readonly updatedAt: string;
  readonly maxEntries: number;
  readonly entries: Readonly<Record<string, DmInboxEntry>>;
}

export const DEFAULT_DM_INBOX_MAX_ENTRIES = 500;
const MAX_ALLOWED_INBOX_ENTRIES = 2000;

export class DmInboxError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "DmInboxError";
    this.code = code;
  }
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === "ENOENT"
  );
}

function isDmInboxStatus(value: unknown): value is DmInboxStatus {
  return value === "pending" || value === "approved" || value === "rejected" || value === "opted_out";
}

function sanitizeShortText(value: string | undefined, maxLen: number): string | undefined {
  if (value === undefined) return undefined;
  const cleaned = redactText(value)
    .text.replace(/[\r\n\t]+/g, " ")
    .trim();
  if (cleaned.length === 0) return undefined;
  return cleaned.slice(0, maxLen);
}

export function createEmptyDmInbox(
  nowIso = new Date().toISOString(),
  maxEntries = DEFAULT_DM_INBOX_MAX_ENTRIES,
): DmInboxState {
  return {
    schemaVersion: 1,
    updatedAt: nowIso,
    maxEntries: Math.max(10, Math.min(maxEntries, MAX_ALLOWED_INBOX_ENTRIES)),
    entries: {},
  };
}

export function parseDmInboxState(raw: unknown): DmInboxState {
  if (!isRecord(raw)) {
    throw new DmInboxError("DM_INBOX_INVALID", "dm-inbox.json must be a JSON object.");
  }
  const version = raw["schemaVersion"] ?? 1;
  if (version !== 1) {
    throw new DmInboxError("DM_INBOX_INVALID", `Unsupported dm-inbox schemaVersion: ${String(version)}.`);
  }
  const updatedAt =
    typeof raw["updatedAt"] === "string" && Number.isFinite(Date.parse(raw["updatedAt"]))
      ? raw["updatedAt"]
      : new Date().toISOString();
  const maxRaw = raw["maxEntries"] ?? DEFAULT_DM_INBOX_MAX_ENTRIES;
  if (
    typeof maxRaw !== "number" ||
    !Number.isInteger(maxRaw) ||
    maxRaw < 10 ||
    maxRaw > MAX_ALLOWED_INBOX_ENTRIES
  ) {
    throw new DmInboxError(
      "DM_INBOX_INVALID",
      `dm-inbox.json maxEntries must be an integer between 10 and ${MAX_ALLOWED_INBOX_ENTRIES}.`,
    );
  }
  const entriesRaw = raw["entries"] ?? {};
  if (!isRecord(entriesRaw)) {
    throw new DmInboxError("DM_INBOX_INVALID", "dm-inbox.json entries must be an object keyed by user ID.");
  }

  const entries: Record<string, DmInboxEntry> = {};
  for (const [userId, val] of Object.entries(entriesRaw)) {
    if (!isValidSnowflake(userId)) {
      throw new DmInboxError("DM_INBOX_INVALID", `Invalid user snowflake in dm-inbox.json: ${userId}.`);
    }
    if (!isRecord(val) || !isDmInboxStatus(val["status"])) {
      throw new DmInboxError("DM_INBOX_INVALID", `Invalid dm-inbox entry for user ${userId}.`);
    }
    const channelId =
      typeof val["channelId"] === "string" && isValidSnowflake(val["channelId"])
        ? val["channelId"]
        : undefined;
    const lastMessageId =
      typeof val["lastMessageId"] === "string" && isValidSnowflake(val["lastMessageId"])
        ? val["lastMessageId"]
        : undefined;
    const lastReadMessageId =
      typeof val["lastReadMessageId"] === "string" && isValidSnowflake(val["lastReadMessageId"])
        ? val["lastReadMessageId"]
        : undefined;
    const firstSeenAt =
      typeof val["firstSeenAt"] === "string" && Number.isFinite(Date.parse(val["firstSeenAt"]))
        ? val["firstSeenAt"]
        : updatedAt;
    const entryUpdatedAt =
      typeof val["updatedAt"] === "string" && Number.isFinite(Date.parse(val["updatedAt"]))
        ? val["updatedAt"]
        : updatedAt;
    const optedInAt =
      typeof val["optedInAt"] === "string" && Number.isFinite(Date.parse(val["optedInAt"]))
        ? val["optedInAt"]
        : undefined;
    const lastMessageAt =
      typeof val["lastMessageAt"] === "string" && Number.isFinite(Date.parse(val["lastMessageAt"]))
        ? val["lastMessageAt"]
        : undefined;
    const unreadRaw = val["unreadCount"] ?? 0;
    const unreadCount =
      typeof unreadRaw === "number" && Number.isInteger(unreadRaw) && unreadRaw >= 0
        ? Math.min(unreadRaw, 10_000)
        : 0;
    const username = sanitizeShortText(
      typeof val["username"] === "string" ? val["username"] : undefined,
      80,
    );
    const globalName = sanitizeShortText(
      typeof val["globalName"] === "string" ? val["globalName"] : undefined,
      80,
    );
    const requestNote = sanitizeShortText(
      typeof val["requestNote"] === "string" ? val["requestNote"] : undefined,
      160,
    );

    entries[userId] = {
      userId,
      ...(username !== undefined ? { username } : {}),
      ...(globalName !== undefined ? { globalName } : {}),
      ...(channelId !== undefined ? { channelId } : {}),
      status: val["status"],
      firstSeenAt,
      updatedAt: entryUpdatedAt,
      ...(optedInAt !== undefined ? { optedInAt } : {}),
      ...(lastMessageId !== undefined ? { lastMessageId } : {}),
      ...(lastMessageAt !== undefined ? { lastMessageAt } : {}),
      ...(lastReadMessageId !== undefined ? { lastReadMessageId } : {}),
      unreadCount,
      ...(requestNote !== undefined ? { requestNote } : {}),
    };
  }

  return pruneInboxEntries({
    schemaVersion: 1,
    updatedAt,
    maxEntries: maxRaw,
    entries,
  });
}

function evictionPriority(status: DmInboxStatus): number {
  if (status === "rejected" || status === "opted_out") return 0;
  if (status === "pending") return 1;
  return 2;
}

export function pruneInboxEntries(state: DmInboxState): DmInboxState {
  const list = Object.values(state.entries);
  if (list.length <= state.maxEntries) {
    return state;
  }
  // Evict rejected/opted_out oldest first, then oldest pending, preserving approved entries as long as possible.
  const sortedForEviction = [...list].sort((a, b) => {
    const prioDiff = evictionPriority(a.status) - evictionPriority(b.status);
    if (prioDiff !== 0) return prioDiff;
    return Date.parse(a.updatedAt) - Date.parse(b.updatedAt);
  });
  const dropCount = list.length - state.maxEntries;
  const dropIds = new Set(sortedForEviction.slice(0, dropCount).map((e) => e.userId));
  const kept: Record<string, DmInboxEntry> = {};
  for (const [uid, entry] of Object.entries(state.entries)) {
    if (!dropIds.has(uid)) kept[uid] = entry;
  }
  return { ...state, entries: kept };
}

export function loadDmInbox(
  inboxPath: string,
  options?: { readonly platform?: NodeJS.Platform | undefined },
): { readonly state: DmInboxState; readonly exists: boolean } {
  let stat;
  try {
    stat = lstatSync(inboxPath);
  } catch (error) {
    if (isEnoent(error)) {
      return { state: createEmptyDmInbox(), exists: false };
    }
    throw error;
  }

  if (stat.isSymbolicLink()) {
    throw new DmInboxError("DM_INBOX_SYMLINK", "Refusing to read dm-inbox.json through a symlink.");
  }
  if (!stat.isFile()) {
    throw new DmInboxError("DM_INBOX_INVALID_FILE", "dm-inbox.json must be a regular file.");
  }

  const platform = options?.platform ?? process.platform;
  if (platform !== "win32") {
    const dirStat = lstatSync(path.dirname(inboxPath));
    if (dirStat.isSymbolicLink()) {
      throw new DmInboxError(
        "DM_INBOX_SYMLINK",
        "Refusing to read dm-inbox.json from a symlinked directory.",
      );
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new DmInboxError(
        "DM_INBOX_PERMISSIONS",
        `Insecure permissions on dm-inbox.json (mode ${(stat.mode & 0o777).toString(8)}). Fix with: chmod 600 <dmInboxPath>.`,
      );
    }
    if ((dirStat.mode & 0o077) !== 0) {
      throw new DmInboxError(
        "DM_INBOX_DIR_PERMISSIONS",
        `Insecure permissions on dm-inbox directory (mode ${(dirStat.mode & 0o777).toString(8)}). Fix with: chmod 700 <dataDir>.`,
      );
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(inboxPath, "utf8"));
  } catch (error) {
    throw new DmInboxError(
      "DM_INBOX_PARSE_ERROR",
      `Failed to parse dm-inbox.json: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  return { state: parseDmInboxState(parsed), exists: true };
}

export function saveDmInbox(inboxPath: string, state: DmInboxState): void {
  const validated = parseDmInboxState(state);
  const dir = path.dirname(inboxPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirStat = lstatSync(dir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new DmInboxError(
      "DM_INBOX_SYMLINK",
      "Refusing to write dm-inbox.json into a symlinked directory.",
    );
  }
  if (process.platform !== "win32") {
    chmodSync(dir, 0o700);
  }

  try {
    const existing = lstatSync(inboxPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new DmInboxError(
        "DM_INBOX_SYMLINK",
        "Refusing to overwrite symlinked or non-regular dm-inbox.json.",
      );
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  const tmpPath = `${inboxPath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  writeFileSync(tmpPath, `${JSON.stringify(validated, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
  if (process.platform !== "win32") {
    chmodSync(tmpPath, 0o600);
  }
  renameSync(tmpPath, inboxPath);
}

export function upsertPendingOptInRequest(
  state: DmInboxState,
  input: {
    readonly userId: string;
    readonly username?: string | undefined;
    readonly globalName?: string | undefined;
    readonly channelId?: string | undefined;
    readonly messageId?: string | undefined;
    readonly requestNote?: string | undefined;
    readonly nowIso?: string | undefined;
  },
): DmInboxState {
  const nowIso = input.nowIso ?? new Date().toISOString();
  const prev = state.entries[input.userId];
  const username = sanitizeShortText(input.username, 80) ?? prev?.username;
  const globalName = sanitizeShortText(input.globalName, 80) ?? prev?.globalName;
  const requestNote = sanitizeShortText(input.requestNote, 160) ?? prev?.requestNote;
  const channelId = input.channelId ?? prev?.channelId;
  const lastMessageId = input.messageId ?? prev?.lastMessageId;

  const entry: DmInboxEntry = {
    userId: input.userId,
    ...(username !== undefined ? { username } : {}),
    ...(globalName !== undefined ? { globalName } : {}),
    ...(channelId !== undefined ? { channelId } : {}),
    status: "pending",
    firstSeenAt: prev?.firstSeenAt ?? nowIso,
    updatedAt: nowIso,
    ...(lastMessageId !== undefined ? { lastMessageId } : {}),
    lastMessageAt: nowIso,
    ...(prev?.lastReadMessageId !== undefined ? { lastReadMessageId: prev.lastReadMessageId } : {}),
    unreadCount: prev?.unreadCount ?? 0,
    ...(requestNote !== undefined ? { requestNote } : {}),
  };

  return pruneInboxEntries({
    ...state,
    updatedAt: nowIso,
    entries: { ...state.entries, [input.userId]: entry },
  });
}

export function markDmApprovedInInbox(
  state: DmInboxState,
  input: {
    readonly userId: string;
    readonly username?: string | undefined;
    readonly globalName?: string | undefined;
    readonly channelId?: string | undefined;
    readonly optedInAt?: string | undefined;
    readonly nowIso?: string | undefined;
  },
): DmInboxState {
  const nowIso = input.nowIso ?? new Date().toISOString();
  const prev = state.entries[input.userId];
  const username = sanitizeShortText(input.username, 80) ?? prev?.username;
  const globalName = sanitizeShortText(input.globalName, 80) ?? prev?.globalName;
  const channelId = input.channelId ?? prev?.channelId;

  const entry: DmInboxEntry = {
    userId: input.userId,
    ...(username !== undefined ? { username } : {}),
    ...(globalName !== undefined ? { globalName } : {}),
    ...(channelId !== undefined ? { channelId } : {}),
    status: "approved",
    firstSeenAt: prev?.firstSeenAt ?? nowIso,
    updatedAt: nowIso,
    optedInAt: input.optedInAt ?? prev?.optedInAt ?? nowIso,
    ...(prev?.lastMessageId !== undefined ? { lastMessageId: prev.lastMessageId } : {}),
    ...(prev?.lastMessageAt !== undefined ? { lastMessageAt: prev.lastMessageAt } : {}),
    ...(prev?.lastReadMessageId !== undefined ? { lastReadMessageId: prev.lastReadMessageId } : {}),
    unreadCount: prev?.unreadCount ?? 0,
    ...(prev?.requestNote !== undefined ? { requestNote: prev.requestNote } : {}),
  };

  return pruneInboxEntries({
    ...state,
    updatedAt: nowIso,
    entries: { ...state.entries, [input.userId]: entry },
  });
}

export function markDmStatusInInbox(
  state: DmInboxState,
  userId: string,
  status: "rejected" | "opted_out",
  nowIso = new Date().toISOString(),
): DmInboxState {
  const prev = state.entries[userId];
  const entry: DmInboxEntry = {
    userId,
    ...(prev?.username !== undefined ? { username: prev.username } : {}),
    ...(prev?.globalName !== undefined ? { globalName: prev.globalName } : {}),
    ...(prev?.channelId !== undefined ? { channelId: prev.channelId } : {}),
    status,
    firstSeenAt: prev?.firstSeenAt ?? nowIso,
    updatedAt: nowIso,
    ...(prev?.lastMessageId !== undefined ? { lastMessageId: prev.lastMessageId } : {}),
    ...(prev?.lastMessageAt !== undefined ? { lastMessageAt: prev.lastMessageAt } : {}),
    ...(prev?.lastReadMessageId !== undefined ? { lastReadMessageId: prev.lastReadMessageId } : {}),
    unreadCount: 0,
  };
  return pruneInboxEntries({
    ...state,
    updatedAt: nowIso,
    entries: { ...state.entries, [userId]: entry },
  });
}

export function recordIncomingApprovedDm(
  state: DmInboxState,
  input: {
    readonly userId: string;
    readonly username?: string | undefined;
    readonly globalName?: string | undefined;
    readonly channelId: string;
    readonly messageId: string;
    readonly messageTimestamp?: string | undefined;
    readonly nowIso?: string | undefined;
  },
): DmInboxState {
  const nowIso = input.nowIso ?? new Date().toISOString();
  const prev = state.entries[input.userId];
  const username = sanitizeShortText(input.username, 80) ?? prev?.username;
  const globalName = sanitizeShortText(input.globalName, 80) ?? prev?.globalName;
  const isDuplicateMsg = prev?.lastMessageId === input.messageId;
  const unreadCount = isDuplicateMsg
    ? prev?.unreadCount ?? 0
    : Math.min((prev?.unreadCount ?? 0) + 1, 10_000);

  const entry: DmInboxEntry = {
    userId: input.userId,
    ...(username !== undefined ? { username } : {}),
    ...(globalName !== undefined ? { globalName } : {}),
    channelId: input.channelId,
    status: "approved",
    firstSeenAt: prev?.firstSeenAt ?? nowIso,
    updatedAt: nowIso,
    optedInAt: prev?.optedInAt ?? nowIso,
    lastMessageId: input.messageId,
    lastMessageAt: input.messageTimestamp ?? nowIso,
    ...(prev?.lastReadMessageId !== undefined ? { lastReadMessageId: prev.lastReadMessageId } : {}),
    unreadCount,
    ...(prev?.requestNote !== undefined ? { requestNote: prev.requestNote } : {}),
  };

  return pruneInboxEntries({
    ...state,
    updatedAt: nowIso,
    entries: { ...state.entries, [input.userId]: entry },
  });
}

export function markDmReadInInbox(
  state: DmInboxState,
  userId: string,
  nowIso = new Date().toISOString(),
): { readonly state: DmInboxState; readonly updated: boolean } {
  const prev = state.entries[userId];
  if (prev === undefined) {
    return { state, updated: false };
  }
  const entry: DmInboxEntry = {
    ...prev,
    updatedAt: nowIso,
    ...(prev.lastMessageId !== undefined ? { lastReadMessageId: prev.lastMessageId } : {}),
    unreadCount: 0,
  };
  return {
    updated: true,
    state: {
      ...state,
      updatedAt: nowIso,
      entries: { ...state.entries, [userId]: entry },
    },
  };
}

export function listDmInboxEntries(
  state: DmInboxState,
  options?: {
    readonly status?: DmInboxStatus | undefined;
    readonly unreadOnly?: boolean | undefined;
  },
): readonly DmInboxEntry[] {
  const out = Object.values(state.entries).filter((entry) => {
    if (options?.status !== undefined && entry.status !== options.status) return false;
    if (options?.unreadOnly === true && entry.unreadCount <= 0) return false;
    return true;
  });
  out.sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  return out;
}
