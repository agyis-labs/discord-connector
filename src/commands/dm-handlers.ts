// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { readFileSync } from "node:fs";

import {
  evaluateDmUserAccess,
  hashDmInviteCode,
  isDmAccessMode,
  isDmOptInPolicy,
  listApprovedDmUsers,
  loadConnectorPolicy,
  PolicyError,
  saveConnectorPolicy,
  type ConnectorPolicy,
  type DmAccessMode,
  type DmOptInPolicy,
} from "../config/policy.ts";
import type { DiscordRestClient } from "../discord/client.ts";
import {
  listDmInboxEntries,
  loadDmInbox,
  type DmInboxStatus,
} from "../discord/dm-inbox.ts";
import {
  approveDmRequest,
  markDmConversationRead,
  rejectDmRequest,
} from "../discord/dm-optin.ts";
import {
  listApprovedDms,
  queryDmMessages,
  readDmMessages,
  replyToDm,
} from "../discord/dm.ts";
import { createDmGatewayListener } from "../discord/gateway.ts";
import { assertSnowflake } from "../discord/validation.ts";
import { WriteGuardError } from "../discord/write-guards.ts";
import { PartialChunkPostError } from "../discord/writer.ts";
import { formatSafeError, redactDeep, wrapUntrustedDiscordContent } from "../security/redaction.ts";
import { appendAuditRecord, assertAuditLogPathSafe } from "../telemetry/audit.ts";
import {
  CliUsageError,
  getBoolFlag,
  getIntFlag,
  getRequiredStringFlag,
  getStringFlag,
  type ParsedArgs,
} from "./args.ts";
import { parseEmbedFromArgs } from "./write-handlers.ts";

function parseDmAccessMode(raw: string): DmAccessMode {
  if (isDmAccessMode(raw)) return raw;
  throw new CliUsageError(
    `Invalid DM mode "${raw}": expected read | read_attachments | write_reply.`,
  );
}

function parseDmOptInMode(raw: string): DmOptInPolicy {
  if (isDmOptInPolicy(raw)) return raw;
  throw new CliUsageError(
    `Invalid --opt-in-mode "${raw}": expected operator_approval | invite_code | manual_only.`,
  );
}

function parseInboxStatusFilter(raw: string): DmInboxStatus | "all" {
  if (raw === "pending" || raw === "approved" || raw === "rejected" || raw === "opted_out" || raw === "all") {
    return raw;
  }
  throw new CliUsageError(
    `Invalid --status "${raw}": expected pending | approved | rejected | opted_out | all.`,
  );
}

function appendBestEffort(
  writeAuditLogPath: string,
  entry: Parameters<typeof appendAuditRecord>[1],
): void {
  try {
    appendAuditRecord(writeAuditLogPath, entry);
  } catch (auditErr) {
    process.stderr.write(
      `Warning: failed to append write audit record: ${formatSafeError(auditErr)}\n`,
    );
  }
}

export function handlePolicyDmSubcommand(params: {
  readonly sub: string;
  readonly parsed: ParsedArgs;
  readonly policyPath: string;
  readonly runtimeWriteEnabled: boolean;
  readonly writeOut: (data: unknown, asJson: boolean) => void;
  readonly asJson: boolean;
}): boolean {
  const { sub, parsed, policyPath, runtimeWriteEnabled, writeOut, asJson } = params;

  if (sub === "set-dm") {
    const enable = getBoolFlag(parsed, "--enable");
    const disable = getBoolFlag(parsed, "--disable");
    if (enable && disable) {
      throw new CliUsageError("Cannot pass both --enable and --disable to 'policy set-dm'.");
    }
    const setInviteCodeStdin = getBoolFlag(parsed, "--set-invite-code-stdin");
    const clearInviteCode = getBoolFlag(parsed, "--clear-invite-code");
    if (setInviteCodeStdin && clearInviteCode) {
      throw new CliUsageError(
        "Cannot pass both --set-invite-code-stdin and --clear-invite-code to 'policy set-dm'.",
      );
    }
    const rawOptIn = getStringFlag(parsed, "--opt-in-mode");
    const rawDefaultMode = getStringFlag(parsed, "--default-mode");
    if (
      !enable &&
      !disable &&
      !setInviteCodeStdin &&
      !clearInviteCode &&
      rawOptIn === undefined &&
      rawDefaultMode === undefined
    ) {
      throw new CliUsageError(
        "Usage: agyis-dc policy set-dm [--enable|--disable] [--opt-in-mode operator_approval|invite_code|manual_only] [--default-mode read|read_attachments|write_reply] [--set-invite-code-stdin|--clear-invite-code] [--json]",
      );
    }

    const loaded = loadConnectorPolicy(policyPath);
    const nextEnabled = enable ? true : disable ? false : loaded.policy.dms.enabled;
    const nextOptInMode =
      rawOptIn !== undefined ? parseDmOptInMode(rawOptIn) : loaded.policy.dms.optInMode;
    const nextDefaultMode =
      rawDefaultMode !== undefined
        ? parseDmAccessMode(rawDefaultMode)
        : loaded.policy.dms.defaultApprovedMode;

    let nextInviteHash = loaded.policy.dms.inviteCodeSha256;
    if (setInviteCodeStdin) {
      const code = readFileSync(0, "utf8").trim();
      if (code.length < 6) {
        throw new CliUsageError(
          "Provide an invite code (>= 6 chars) on stdin (e.g. printf '%s' \"$CODE\" | agyis-dc policy set-dm --set-invite-code-stdin).",
        );
      }
      nextInviteHash = hashDmInviteCode(code);
    } else if (clearInviteCode) {
      nextInviteHash = undefined;
    }

    const nextDms = {
      enabled: nextEnabled,
      optInMode: nextOptInMode,
      defaultApprovedMode: nextDefaultMode,
      ...(nextInviteHash !== undefined ? { inviteCodeSha256: nextInviteHash } : {}),
      users: loaded.policy.dms.users,
      denyUsers: loaded.policy.dms.denyUsers,
    };

    const nextPolicy: ConnectorPolicy = {
      ...loaded.policy,
      dms: nextDms,
    };
    saveConnectorPolicy(policyPath, nextPolicy);
    writeOut(
      {
        updated: true,
        dms: {
          enabled: nextPolicy.dms.enabled,
          optInMode: nextPolicy.dms.optInMode,
          defaultApprovedMode: nextPolicy.dms.defaultApprovedMode,
          inviteCodeConfigured: nextPolicy.dms.inviteCodeSha256 !== undefined,
          approvedUserCount: listApprovedDmUsers(nextPolicy.dms).length,
        },
      },
      asJson,
    );
    return true;
  }

  if (sub === "allow-dm") {
    const userId = assertSnowflake(getRequiredStringFlag(parsed, "--user"), "user_id");
    const loaded = loadConnectorPolicy(policyPath);
    const modeRaw = getStringFlag(parsed, "--mode");
    const mode =
      modeRaw !== undefined ? parseDmAccessMode(modeRaw) : loaded.policy.dms.defaultApprovedMode;
    const channelIdRaw = getStringFlag(parsed, "--channel");
    const channelId =
      channelIdRaw !== undefined ? assertSnowflake(channelIdRaw, "channel_id") : undefined;
    const label = getStringFlag(parsed, "--label");
    const note = getStringFlag(parsed, "--note");
    const existing = loaded.policy.dms.users[userId];
    const effectiveChannelId = channelId ?? existing?.channelId;
    const effectiveLabel = label ?? existing?.label;
    const effectiveNote = note ?? existing?.note;
    const optedInAt = existing?.optedInAt ?? new Date().toISOString();

    const nextPolicy: ConnectorPolicy = {
      ...loaded.policy,
      dms: {
        ...loaded.policy.dms,
        users: {
          ...loaded.policy.dms.users,
          [userId]: {
            mode,
            ...(effectiveChannelId !== undefined ? { channelId: effectiveChannelId } : {}),
            ...(effectiveLabel !== undefined ? { label: effectiveLabel } : {}),
            ...(effectiveNote !== undefined ? { note: effectiveNote } : {}),
            optedInAt,
          },
        },
        denyUsers: loaded.policy.dms.denyUsers.filter((id) => id !== userId),
      },
    };
    saveConnectorPolicy(policyPath, nextPolicy);
    writeOut(
      {
        updated: true,
        dmsEnabled: nextPolicy.dms.enabled,
        userId,
        mode,
        ...(effectiveChannelId !== undefined ? { channelId: effectiveChannelId } : {}),
        ...(effectiveLabel !== undefined ? { label: effectiveLabel } : {}),
        ...(effectiveNote !== undefined ? { note: effectiveNote } : {}),
        optedInAt,
      },
      asJson,
    );
    return true;
  }

  if (sub === "deny-dm") {
    const userId = assertSnowflake(getRequiredStringFlag(parsed, "--user"), "user_id");
    const loaded = loadConnectorPolicy(policyPath);
    const denySet = new Set(loaded.policy.dms.denyUsers);
    denySet.add(userId);
    const nextUsers = { ...loaded.policy.dms.users };
    delete nextUsers[userId];

    const nextPolicy: ConnectorPolicy = {
      ...loaded.policy,
      dms: {
        ...loaded.policy.dms,
        users: nextUsers,
        denyUsers: [...denySet],
      },
    };
    saveConnectorPolicy(policyPath, nextPolicy);
    writeOut({ updated: true, userId, denied: true }, asJson);
    return true;
  }

  if (sub === "list-dms") {
    const writeOnly = getBoolFlag(parsed, "--write-only");
    const loaded = loadConnectorPolicy(policyPath);
    const approved = listApprovedDmUsers(loaded.policy.dms, writeOnly);
    writeOut(
      {
        exists: loaded.exists,
        enabled: loaded.policy.dms.enabled,
        optInMode: loaded.policy.dms.optInMode,
        defaultApprovedMode: loaded.policy.dms.defaultApprovedMode,
        inviteCodeConfigured: loaded.policy.dms.inviteCodeSha256 !== undefined,
        allowWrite: loaded.policy.allowWrite,
        writeOnly,
        approvedCount: approved.length,
        denyCount: loaded.policy.dms.denyUsers.length,
        users: approved,
      },
      asJson,
    );
    return true;
  }

  if (sub === "check-dm") {
    const userId = assertSnowflake(getRequiredStringFlag(parsed, "--user"), "user_id");
    const channelIdRaw = getStringFlag(parsed, "--channel");
    const channelId =
      channelIdRaw !== undefined ? assertSnowflake(channelIdRaw, "channel_id") : undefined;
    const mode = parseDmAccessMode(getStringFlag(parsed, "--mode") ?? "read");
    const loaded = loadConnectorPolicy(policyPath);
    const decision = evaluateDmUserAccess(loaded.policy, {
      userId,
      channelId,
      requiredMode: mode,
      runtimeWriteEnabled,
    });
    writeOut(decision, asJson);
    if (!decision.allowed) {
      process.exitCode = 1;
    }
    return true;
  }

  return false;
}

export async function dispatchDmCommand(params: {
  readonly parsed: ParsedArgs;
  readonly policy: ConnectorPolicy;
  readonly policyPath: string;
  readonly dmInboxPath: string;
  readonly createClient: () => DiscordRestClient;
  readonly resolveToken: () => { readonly token: string };
  readonly runtimeWriteEnabled: boolean;
  readonly writeAuditLogPath: string;
}): Promise<unknown> {
  const {
    parsed,
    policy,
    policyPath,
    dmInboxPath,
    createClient,
    resolveToken,
    runtimeWriteEnabled,
    writeAuditLogPath,
  } = params;
  const sub = parsed.positionals[1];

  if (sub === "list") {
    const resolveChannels = getBoolFlag(parsed, "--resolve");
    const includeLatestMessage = getBoolFlag(parsed, "--include-latest");
    const { state: inboxState } = loadDmInbox(dmInboxPath);
    const client = resolveChannels || includeLatestMessage ? createClient() : undefined;
    const res = await listApprovedDms(client, policy, {
      writeOnly: getBoolFlag(parsed, "--write-only"),
      unreadOnly: getBoolFlag(parsed, "--unread-only"),
      resolveChannels,
      includeLatestMessage,
      maxUsers: getIntFlag(parsed, "--max-users"),
      inboxState,
    });
    return wrapUntrustedDiscordContent(res, res.warnings);
  }

  if (sub === "requests") {
    const statusFilter = parseInboxStatusFilter(getStringFlag(parsed, "--status") ?? "pending");
    const { state, exists } = loadDmInbox(dmInboxPath);
    const entries = listDmInboxEntries(state, {
      status: statusFilter === "all" ? undefined : statusFilter,
      unreadOnly: getBoolFlag(parsed, "--unread-only"),
    });
    return wrapUntrustedDiscordContent({
      inboxExists: exists,
      dmsEnabled: policy.dms.enabled,
      optInMode: policy.dms.optInMode,
      statusFilter,
      count: entries.length,
      requests: entries,
    });
  }

  if (sub === "approve") {
    const userId = getRequiredStringFlag(parsed, "--user");
    const modeRaw = getStringFlag(parsed, "--mode");
    const mode = modeRaw !== undefined ? parseDmAccessMode(modeRaw) : undefined;
    const channelId = getStringFlag(parsed, "--channel");
    return approveDmRequest({
      policyPath,
      inboxPath: dmInboxPath,
      userId,
      mode,
      channelId,
      label: getStringFlag(parsed, "--label"),
      note: getStringFlag(parsed, "--note"),
    });
  }

  if (sub === "reject") {
    const userId = getRequiredStringFlag(parsed, "--user");
    return rejectDmRequest({
      policyPath,
      inboxPath: dmInboxPath,
      userId,
      deny: getBoolFlag(parsed, "--deny"),
    });
  }

  if (sub === "mark-read") {
    const userId = getRequiredStringFlag(parsed, "--user");
    return markDmConversationRead({
      inboxPath: dmInboxPath,
      userId,
    });
  }

  if (sub === "read") {
    const userId = getRequiredStringFlag(parsed, "--user");
    const client = createClient();
    const res = await readDmMessages(client, policy, userId, {
      limit: getIntFlag(parsed, "--limit"),
      before: getStringFlag(parsed, "--before"),
      after: getStringFlag(parsed, "--after"),
      around: getStringFlag(parsed, "--around"),
      maxPages: getIntFlag(parsed, "--max-pages"),
      hydrateReplies: getBoolFlag(parsed, "--hydrate-replies"),
      replyDepth: getIntFlag(parsed, "--reply-depth"),
    });
    const auditOut = getStringFlag(parsed, "--output");
    if (auditOut !== undefined) {
      appendAuditRecord(auditOut, {
        action: "read_dm_messages",
        channelId: res.channel.id,
        outcome: "ok",
        itemCount: res.messages.length,
      });
    }
    return wrapUntrustedDiscordContent(res, res.warnings);
  }

  if (sub === "query") {
    const client = createClient();
    const { state: inboxState } = loadDmInbox(dmInboxPath);
    const res = await queryDmMessages(client, policy, {
      userId: getStringFlag(parsed, "--user"),
      contains: getStringFlag(parsed, "--contains"),
      fromUserOnly: getBoolFlag(parsed, "--from-user-only"),
      unreadOnly: getBoolFlag(parsed, "--unread-only"),
      since: getStringFlag(parsed, "--since"),
      limitPerUser: getIntFlag(parsed, "--limit"),
      maxUsers: getIntFlag(parsed, "--max-users"),
      maxResults: getIntFlag(parsed, "--max-results"),
      inboxState,
    });
    return wrapUntrustedDiscordContent(res, res.warnings);
  }

  if (sub === "reply") {
    const userId = getRequiredStringFlag(parsed, "--user");
    const dryRun = !getBoolFlag(parsed, "--send");
    const content = getStringFlag(parsed, "--content");
    const embeds = parseEmbedFromArgs(parsed);
    const attachmentPaths = parsed.multiFlags.get("--attach");
    const uploadRootRaw = process.env["DISCORD_UPLOAD_ROOT"]?.trim();
    const allowedUploadRootDir =
      uploadRootRaw !== undefined && uploadRootRaw.length > 0 ? uploadRootRaw : undefined;

    assertAuditLogPathSafe(writeAuditLogPath);

    try {
      const client = createClient();
      const res = await replyToDm(client, policy, {
        userId,
        content,
        replyToMessageId: getStringFlag(parsed, "--reply-to"),
        embeds,
        splitLongMessages: getBoolFlag(parsed, "--split"),
        attachmentPaths,
        allowedUploadRootDir,
        idempotencyKey: getStringFlag(parsed, "--idempotency-key"),
        allowDuplicate: getBoolFlag(parsed, "--allow-duplicate"),
        dryRun,
        runtimeWriteEnabled,
      });
      appendBestEffort(writeAuditLogPath, {
        action: "cli_dm_reply",
        channelId: res.channelId,
        messageId: res.message?.id,
        dryRun: res.dryRun,
        outcome: "ok",
        contentLength: content?.length ?? 0,
        payloadSha256Prefix: res.payloadHash.slice(0, 12),
      });
      return res;
    } catch (error) {
      const msg = formatSafeError(error);
      const isDenied = error instanceof PolicyError || error instanceof WriteGuardError;
      const partialId =
        error instanceof PartialChunkPostError ? error.sentMessageIds.join(",") : undefined;
      appendBestEffort(writeAuditLogPath, {
        action: "cli_dm_reply",
        ...(partialId !== undefined ? { messageId: partialId } : {}),
        dryRun,
        outcome: isDenied ? "denied" : "error",
        detail: msg.slice(0, 240),
      });
      throw error;
    }
  }

  if (sub === "listen") {
    const { token } = resolveToken();
    const client = createClient();
    const controller = new AbortController();
    const onSig = (): void => {
      controller.abort();
    };
    process.on("SIGINT", onSig);
    process.on("SIGTERM", onSig);

    const gateway = createDmGatewayListener({
      token,
      client,
      policyPath,
      inboxPath: dmInboxPath,
      autoAck: !getBoolFlag(parsed, "--no-auto-ack"),
      signal: controller.signal,
      onEvent: (ev) => {
        const line = JSON.stringify(
          redactDeep({
            ts: new Date().toISOString(),
            ...ev,
          }),
        );
        process.stdout.write(`${line}\n`);
      },
    });

    try {
      await gateway.start();
    } finally {
      process.off("SIGINT", onSig);
      process.off("SIGTERM", onSig);
    }
    return { stopped: true };
  }

  throw new CliUsageError(
    "Usage: agyis-dc dm <list|requests|approve|reject|mark-read|read|query|reply|listen> [options] [--json]",
  );
}
