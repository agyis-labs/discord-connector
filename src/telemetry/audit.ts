// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { appendFileSync, chmodSync, lstatSync, mkdirSync } from "node:fs";
import path from "node:path";

import { redactDeep } from "../security/redaction.ts";

/**
 * Metadata-only Audit Pipeline v2 JSONL record (never records raw Discord message bodies or tokens).
 */
export interface DiscordAuditRecord {
  readonly schema: "audit.v2";
  readonly source: "discord-connector";
  readonly recordType: "tool_calls";
  readonly timestamp: string;
  readonly action: string;
  readonly guildId?: string | undefined;
  readonly channelId?: string | undefined;
  readonly messageId?: string | undefined;
  readonly outcome: "ok" | "denied" | "error";
  readonly dryRun?: boolean | undefined;
  readonly itemCount?: number | undefined;
  readonly contentLength?: number | undefined;
  readonly payloadSha256Prefix?: string | undefined;
  readonly detail?: string | undefined;
}

export function buildAuditRecord(
  input: Omit<DiscordAuditRecord, "schema" | "source" | "recordType" | "timestamp"> & {
    readonly timestamp?: string | undefined;
  },
): DiscordAuditRecord {
  const record: DiscordAuditRecord = {
    schema: "audit.v2",
    source: "discord-connector",
    recordType: "tool_calls",
    timestamp: input.timestamp ?? new Date().toISOString(),
    action: input.action,
    outcome: input.outcome,
    ...(input.guildId !== undefined ? { guildId: input.guildId } : {}),
    ...(input.channelId !== undefined ? { channelId: input.channelId } : {}),
    ...(input.messageId !== undefined ? { messageId: input.messageId } : {}),
    ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
    ...(input.itemCount !== undefined ? { itemCount: input.itemCount } : {}),
    ...(input.contentLength !== undefined ? { contentLength: input.contentLength } : {}),
    ...(input.payloadSha256Prefix !== undefined
      ? { payloadSha256Prefix: input.payloadSha256Prefix }
      : {}),
    ...(input.detail !== undefined ? { detail: input.detail } : {}),
  };
  return redactDeep(record);
}

export function formatAuditJsonl(records: readonly DiscordAuditRecord[]): string {
  return records.map((r) => JSON.stringify(r)).join("\n") + (records.length > 0 ? "\n" : "");
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === "ENOENT"
  );
}

/**
 * Validates that the audit log target and parent directory are safe (non-symlink) before executing a live write.
 */
export function assertAuditLogPathSafe(logPath: string): void {
  const dir = path.dirname(logPath);
  try {
    const dirStat = lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new Error("Refusing to write audit log into a symlinked or non-directory path.");
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  try {
    const fileStat = lstatSync(logPath);
    if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
      throw new Error("Refusing to write audit log to a symlink or non-regular file.");
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }
}

/**
 * Safely appends a redacted metadata-only audit.v2 JSONL record to a 0600 file.
 * Creates missing parent directory at 0700 without mutating permissions on pre-existing shared directories (e.g. /tmp).
 */
export function appendAuditRecord(
  logPath: string,
  input: Omit<DiscordAuditRecord, "schema" | "source" | "recordType" | "timestamp">,
): DiscordAuditRecord {
  assertAuditLogPathSafe(logPath);
  const dir = path.dirname(logPath);
  let dirExisted = true;
  try {
    lstatSync(dir);
  } catch (error) {
    if (isEnoent(error)) {
      dirExisted = false;
    } else {
      throw error;
    }
  }
  if (!dirExisted) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      chmodSync(dir, 0o700);
    }
  }

  const record = buildAuditRecord(input);
  appendFileSync(logPath, formatAuditJsonl([record]), { encoding: "utf8", mode: 0o600 });
  if (process.platform !== "win32") {
    chmodSync(logPath, 0o600);
  }
  return record;
}
