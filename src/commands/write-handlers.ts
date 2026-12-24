// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { PolicyError, type ConnectorPolicy } from "../config/policy.ts";
import type { DiscordRestClient } from "../discord/client.ts";
import {
  WriteGuardError,
  type OutboundEmbedField,
  type OutboundEmbedInput,
} from "../discord/write-guards.ts";
import {
  addReaction,
  createForumPost,
  createThread,
  editMessage,
  PartialChunkPostError,
  postReply,
} from "../discord/writer.ts";
import { formatSafeError } from "../security/redaction.ts";
import { appendAuditRecord, assertAuditLogPathSafe } from "../telemetry/audit.ts";
import {
  CliUsageError,
  getBoolFlag,
  getIntFlag,
  getRequiredStringFlag,
  getStringFlag,
  type ParsedArgs,
} from "./args.ts";

export function parseEmbedFromArgs(parsed: ParsedArgs): readonly OutboundEmbedInput[] | undefined {
  const title = getStringFlag(parsed, "--embed-title");
  const description = getStringFlag(parsed, "--embed-description");
  const url = getStringFlag(parsed, "--embed-url");
  const footerText = getStringFlag(parsed, "--embed-footer");
  const rawColor = getStringFlag(parsed, "--embed-color");
  const rawFields = parsed.multiFlags.get("--embed-field") ?? [];

  if (
    title === undefined &&
    description === undefined &&
    url === undefined &&
    footerText === undefined &&
    rawColor === undefined &&
    rawFields.length === 0
  ) {
    return undefined;
  }

  let color: number | undefined;
  if (rawColor !== undefined) {
    const cleaned = rawColor.trim().replace(/^#/, "");
    if (!/^[0-9a-fA-F]{6}$/.test(cleaned)) {
      throw new CliUsageError("--embed-color expects a 6-digit hex color (e.g. #5865F2).");
    }
    color = Number.parseInt(cleaned, 16);
  }

  const fields: OutboundEmbedField[] = [];
  for (const raw of rawFields) {
    const sep = raw.indexOf("=");
    if (sep <= 0) {
      throw new CliUsageError('--embed-field expects "Name=Value" format.');
    }
    fields.push({
      name: raw.slice(0, sep),
      value: raw.slice(sep + 1),
    });
  }

  return [
    {
      ...(title !== undefined ? { title } : {}),
      ...(description !== undefined ? { description } : {}),
      ...(url !== undefined ? { url } : {}),
      ...(color !== undefined ? { color } : {}),
      ...(footerText !== undefined ? { footerText } : {}),
      ...(fields.length > 0 ? { fields } : {}),
    },
  ];
}

function appendBestEffort(
  writeAuditLogPath: string,
  entry: Parameters<typeof appendAuditRecord>[1],
): void {
  try {
    appendAuditRecord(writeAuditLogPath, entry);
  } catch (auditErr) {
    process.stderr.write(`Warning: failed to append write audit record: ${formatSafeError(auditErr)}\n`);
  }
}

export async function dispatchWriteCommand(params: {
  readonly command: "post" | "edit" | "react" | "forum-post" | "create-thread";
  readonly parsed: ParsedArgs;
  readonly policy: ConnectorPolicy;
  readonly client: DiscordRestClient;
  readonly runtimeWriteEnabled: boolean;
  readonly writeAuditLogPath: string;
}): Promise<unknown> {
  const { command, parsed, policy, client, runtimeWriteEnabled, writeAuditLogPath } = params;
  const dryRun = !getBoolFlag(parsed, "--send");
  const idempotencyKey = getStringFlag(parsed, "--idempotency-key");
  const allowDuplicate = getBoolFlag(parsed, "--allow-duplicate");
  const channelId = getRequiredStringFlag(parsed, "--channel");
  const uploadRootRaw = process.env["DISCORD_UPLOAD_ROOT"]?.trim();
  const allowedUploadRootDir =
    uploadRootRaw !== undefined && uploadRootRaw.length > 0 ? uploadRootRaw : undefined;

  assertAuditLogPathSafe(writeAuditLogPath);

  try {
    if (command === "post") {
      const content = getStringFlag(parsed, "--content");
      const embeds = parseEmbedFromArgs(parsed);
      const attachmentPaths = parsed.multiFlags.get("--attach");
      const res = await postReply(client, policy, {
        channelId,
        content,
        replyToMessageId: getStringFlag(parsed, "--reply-to"),
        embeds,
        splitLongMessages: getBoolFlag(parsed, "--split"),
        attachmentPaths,
        allowedUploadRootDir,
        idempotencyKey,
        allowDuplicate,
        dryRun,
        runtimeWriteEnabled,
      });
      appendBestEffort(writeAuditLogPath, {
        action: "cli_post",
        guildId: res.guildId,
        channelId: res.channelId,
        messageId: res.message?.id,
        dryRun: res.dryRun,
        outcome: "ok",
        contentLength: content?.length ?? 0,
        payloadSha256Prefix: res.payloadHash.slice(0, 12),
      });
      return res;
    }

    if (command === "edit") {
      const messageId = getRequiredStringFlag(parsed, "--message");
      const content = getStringFlag(parsed, "--content");
      const embeds = parseEmbedFromArgs(parsed);
      const res = await editMessage(client, policy, {
        channelId,
        messageId,
        content,
        embeds,
        idempotencyKey,
        allowDuplicate,
        dryRun,
        runtimeWriteEnabled,
      });
      appendBestEffort(writeAuditLogPath, {
        action: "cli_edit",
        guildId: res.guildId,
        channelId: res.channelId,
        messageId: res.messageId,
        dryRun: res.dryRun,
        outcome: "ok",
        contentLength: content?.length ?? 0,
        payloadSha256Prefix: res.payloadHash.slice(0, 12),
      });
      return res;
    }

    if (command === "react") {
      const messageId = getRequiredStringFlag(parsed, "--message");
      const emoji = getRequiredStringFlag(parsed, "--emoji");
      const res = await addReaction(client, policy, {
        channelId,
        messageId,
        emoji,
        idempotencyKey,
        allowDuplicate,
        dryRun,
        runtimeWriteEnabled,
      });
      appendBestEffort(writeAuditLogPath, {
        action: "cli_react",
        guildId: res.guildId,
        channelId: res.channelId,
        messageId: res.messageId,
        dryRun: res.dryRun,
        outcome: "ok",
        payloadSha256Prefix: res.payloadHash.slice(0, 12),
      });
      return res;
    }

    if (command === "forum-post") {
      const title = getRequiredStringFlag(parsed, "--title");
      const content = getRequiredStringFlag(parsed, "--content");
      const embeds = parseEmbedFromArgs(parsed);
      const attachmentPaths = parsed.multiFlags.get("--attach");
      const res = await createForumPost(client, policy, {
        forumChannelId: channelId,
        title,
        content,
        appliedTagIds: parsed.multiFlags.get("--tag"),
        embeds,
        attachmentPaths,
        allowedUploadRootDir,
        idempotencyKey,
        allowDuplicate,
        dryRun,
        runtimeWriteEnabled,
      });
      appendBestEffort(writeAuditLogPath, {
        action: "cli_forum_post",
        guildId: res.guildId,
        channelId: res.forumChannelId,
        messageId: res.thread?.id,
        dryRun: res.dryRun,
        outcome: "ok",
        contentLength: content.length,
        payloadSha256Prefix: res.payloadHash.slice(0, 12),
      });
      return res;
    }

    const name = getRequiredStringFlag(parsed, "--name");
    const rawArchive = getIntFlag(parsed, "--auto-archive");
    if (
      rawArchive !== undefined &&
      rawArchive !== 60 &&
      rawArchive !== 1440 &&
      rawArchive !== 4320 &&
      rawArchive !== 10080
    ) {
      throw new CliUsageError("--auto-archive must be 60, 1440, 4320, or 10080.");
    }
    const res = await createThread(client, policy, {
      channelId,
      name,
      fromMessageId: getStringFlag(parsed, "--from-message"),
      autoArchiveDuration: rawArchive,
      idempotencyKey,
      allowDuplicate,
      dryRun,
      runtimeWriteEnabled,
    });
    appendBestEffort(writeAuditLogPath, {
      action: "cli_create_thread",
      guildId: res.guildId,
      channelId: res.channelId,
      messageId: res.thread?.id,
      dryRun: res.dryRun,
      outcome: "ok",
      contentLength: name.length,
      payloadSha256Prefix: res.payloadHash.slice(0, 12),
    });
    return res;
  } catch (error) {
    const msg = formatSafeError(error);
    const isDenied = error instanceof PolicyError || error instanceof WriteGuardError;
    const partialId =
      error instanceof PartialChunkPostError ? error.sentMessageIds.join(",") : undefined;
    appendBestEffort(writeAuditLogPath, {
      action: `cli_${command.replace("-", "_")}`,
      channelId,
      ...(partialId !== undefined ? { messageId: partialId } : {}),
      dryRun,
      outcome: isDenied ? "denied" : "error",
      detail: msg.slice(0, 240),
    });
    throw error;
  }
}
