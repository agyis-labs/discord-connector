// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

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
  readonly outcome: "ok" | "denied" | "error";
  readonly dryRun?: boolean | undefined;
  readonly itemCount?: number | undefined;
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
    ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
    ...(input.itemCount !== undefined ? { itemCount: input.itemCount } : {}),
    ...(input.detail !== undefined ? { detail: input.detail } : {}),
  };
  return redactDeep(record);
}

export function formatAuditJsonl(records: readonly DiscordAuditRecord[]): string {
  return records.map((r) => JSON.stringify(r)).join("\n") + (records.length > 0 ? "\n" : "");
}
