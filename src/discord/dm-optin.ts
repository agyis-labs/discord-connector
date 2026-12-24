// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import {
  loadConnectorPolicy,
  saveConnectorPolicy,
  verifyDmInviteCode,
  type ConnectorPolicy,
  type DmAccessMode,
} from "../config/policy.ts";
import {
  loadDmInbox,
  markDmApprovedInInbox,
  markDmReadInInbox,
  markDmStatusInInbox,
  recordIncomingApprovedDm,
  saveDmInbox,
  upsertPendingOptInRequest,
  type DmInboxEntry,
} from "./dm-inbox.ts";
import { assertSnowflake } from "./validation.ts";

export interface IncomingGatewayDmEvent {
  readonly messageId: string;
  readonly channelId: string;
  readonly authorId: string;
  readonly authorUsername?: string | undefined;
  readonly authorGlobalName?: string | undefined;
  readonly authorBot: boolean;
  readonly content: string;
  readonly timestamp?: string | undefined;
}

export type DmEventOutcome =
  | "ignored_bot"
  | "ignored_dms_disabled"
  | "ignored_denied_user"
  | "ignored_unapproved"
  | "optin_already_approved"
  | "optin_manual_only"
  | "optin_queued_pending"
  | "optin_auto_approved"
  | "optin_invalid_code"
  | "optin_rate_limited"
  | "opted_out"
  | "recorded_unread";

export interface ProcessedDmEventResult {
  readonly outcome: DmEventOutcome;
  readonly userId: string;
  readonly channelId: string;
  readonly messageId: string;
  readonly ackReply?: string | undefined;
}

export interface DmConsentProcessorOptions {
  readonly policyPath: string;
  readonly inboxPath: string;
  readonly now?: (() => number) | undefined;
  readonly ackCooldownMs?: number | undefined;
  readonly maxCodeFailuresPerHour?: number | undefined;
  readonly maxTrackedUsers?: number | undefined;
}

type ParsedCommand =
  | { readonly kind: "optin"; readonly arg: string }
  | { readonly kind: "optout" }
  | { readonly kind: "message" };

function parseDmCommand(content: string): ParsedCommand {
  const trimmed = content.trim();
  const optInMatch = /^!optin(?:\s+(.*))?$/is.exec(trimmed);
  if (optInMatch !== null) {
    return { kind: "optin", arg: (optInMatch[1] ?? "").trim() };
  }
  if (/^!(?:optout|stop)(?:\s+.*)?$/is.test(trimmed)) {
    return { kind: "optout" };
  }
  return { kind: "message" };
}

export class DmConsentProcessor {
  private readonly policyPath: string;
  private readonly inboxPath: string;
  private readonly now: () => number;
  private readonly ackCooldownMs: number;
  private readonly maxCodeFailuresPerHour: number;
  private readonly maxTrackedUsers: number;
  private readonly lastAckByUser = new Map<string, number>();
  private readonly failedCodeAttempts = new Map<string, number[]>();

  constructor(options: DmConsentProcessorOptions) {
    this.policyPath = options.policyPath;
    this.inboxPath = options.inboxPath;
    this.now = options.now ?? (() => Date.now());
    this.ackCooldownMs = Math.max(1_000, options.ackCooldownMs ?? 60_000);
    this.maxCodeFailuresPerHour = Math.max(1, options.maxCodeFailuresPerHour ?? 5);
    this.maxTrackedUsers = Math.max(32, options.maxTrackedUsers ?? 512);
  }

  private consumeAckCooldown(userId: string): boolean {
    const nowMs = this.now();
    const prev = this.lastAckByUser.get(userId);
    if (prev !== undefined && nowMs - prev < this.ackCooldownMs) {
      return false;
    }
    this.lastAckByUser.delete(userId);
    this.lastAckByUser.set(userId, nowMs);
    while (this.lastAckByUser.size > this.maxTrackedUsers) {
      const oldest = this.lastAckByUser.keys().next().value;
      if (oldest === undefined) break;
      this.lastAckByUser.delete(oldest);
    }
    return true;
  }

  private isCodeRateLimited(userId: string): boolean {
    const cutoff = this.now() - 3_600_000;
    const recent = (this.failedCodeAttempts.get(userId) ?? []).filter((ts) => ts > cutoff);
    if (recent.length === 0) {
      this.failedCodeAttempts.delete(userId);
      return false;
    }
    this.failedCodeAttempts.set(userId, recent);
    return recent.length >= this.maxCodeFailuresPerHour;
  }

  private recordCodeFailure(userId: string): void {
    const nowMs = this.now();
    const cutoff = nowMs - 3_600_000;
    const recent = (this.failedCodeAttempts.get(userId) ?? []).filter((ts) => ts > cutoff);
    recent.push(nowMs);
    this.failedCodeAttempts.delete(userId);
    this.failedCodeAttempts.set(userId, recent);
    while (this.failedCodeAttempts.size > this.maxTrackedUsers) {
      const oldest = this.failedCodeAttempts.keys().next().value;
      if (oldest === undefined) break;
      this.failedCodeAttempts.delete(oldest);
    }
  }

  processIncomingDm(event: IncomingGatewayDmEvent): ProcessedDmEventResult {
    const nowIso = new Date(this.now()).toISOString();
    const base = {
      userId: event.authorId,
      channelId: event.channelId,
      messageId: event.messageId,
    };

    if (event.authorBot) {
      return { ...base, outcome: "ignored_bot" };
    }

    const loadedPolicy = loadConnectorPolicy(this.policyPath);
    const policy = loadedPolicy.policy;
    const cmd = parseDmCommand(event.content);

    // !optout / !stop ALWAYS works so any user can revoke consent immediately.
    if (cmd.kind === "optout") {
      if (policy.dms.users[event.authorId] !== undefined) {
        const nextUsers = { ...policy.dms.users };
        delete nextUsers[event.authorId];
        saveConnectorPolicy(this.policyPath, {
          ...policy,
          dms: {
            ...policy.dms,
            users: nextUsers,
          },
        });
      }
      const { state: inbox } = loadDmInbox(this.inboxPath);
      saveDmInbox(this.inboxPath, markDmStatusInInbox(inbox, event.authorId, "opted_out", nowIso));
      const ackReply = this.consumeAckCooldown(event.authorId)
        ? "You have opted out of bot DMs. Your access has been revoked."
        : undefined;
      return {
        ...base,
        outcome: "opted_out",
        ...(ackReply !== undefined ? { ackReply } : {}),
      };
    }

    if (!policy.dms.enabled) {
      return { ...base, outcome: "ignored_dms_disabled" };
    }

    if (policy.dms.denyUsers.includes(event.authorId)) {
      return { ...base, outcome: "ignored_denied_user" };
    }

    const existingUser = policy.dms.users[event.authorId];

    if (cmd.kind === "optin") {
      if (existingUser !== undefined) {
        const ackReply = this.consumeAckCooldown(event.authorId)
          ? "You are already opted in for bot DMs. Send `!optout` anytime to revoke access."
          : undefined;
        return {
          ...base,
          outcome: "optin_already_approved",
          ...(ackReply !== undefined ? { ackReply } : {}),
        };
      }

      if (policy.dms.optInMode === "manual_only") {
        const ackReply = this.consumeAckCooldown(event.authorId)
          ? "DM opt-in is managed manually by the operator."
          : undefined;
        return {
          ...base,
          outcome: "optin_manual_only",
          ...(ackReply !== undefined ? { ackReply } : {}),
        };
      }

      if (policy.dms.optInMode === "invite_code") {
        if (this.isCodeRateLimited(event.authorId)) {
          return { ...base, outcome: "optin_rate_limited" };
        }
        const firstToken = cmd.arg.split(/\s+/)[0] ?? "";
        if (!verifyDmInviteCode(firstToken, policy.dms.inviteCodeSha256)) {
          this.recordCodeFailure(event.authorId);
          const ackReply = this.consumeAckCooldown(event.authorId)
            ? "Invalid or missing opt-in code. Usage: `!optin <code>`."
            : undefined;
          return {
            ...base,
            outcome: "optin_invalid_code",
            ...(ackReply !== undefined ? { ackReply } : {}),
          };
        }

        const label = event.authorUsername?.trim().slice(0, 80);
        const nextPolicy: ConnectorPolicy = {
          ...policy,
          dms: {
            ...policy.dms,
            users: {
              ...policy.dms.users,
              [event.authorId]: {
                mode: policy.dms.defaultApprovedMode,
                channelId: event.channelId,
                ...(label !== undefined && label.length > 0 ? { label } : {}),
                note: "Auto-approved via invite code",
                optedInAt: nowIso,
              },
            },
          },
        };
        saveConnectorPolicy(this.policyPath, nextPolicy);

        const { state: inbox } = loadDmInbox(this.inboxPath);
        saveDmInbox(
          this.inboxPath,
          markDmApprovedInInbox(inbox, {
            userId: event.authorId,
            username: event.authorUsername,
            globalName: event.authorGlobalName,
            channelId: event.channelId,
            optedInAt: nowIso,
            nowIso,
          }),
        );

        const ackReply = this.consumeAckCooldown(event.authorId)
          ? "You are now opted in for bot DMs. Send `!optout` anytime to revoke access."
          : undefined;
        return {
          ...base,
          outcome: "optin_auto_approved",
          ...(ackReply !== undefined ? { ackReply } : {}),
        };
      }

      // Default: operator_approval -> queue pending request in dm-inbox.json
      const { state: inbox } = loadDmInbox(this.inboxPath);
      saveDmInbox(
        this.inboxPath,
        upsertPendingOptInRequest(inbox, {
          userId: event.authorId,
          username: event.authorUsername,
          globalName: event.authorGlobalName,
          channelId: event.channelId,
          messageId: event.messageId,
          requestNote: cmd.arg.length > 0 ? cmd.arg : undefined,
          nowIso,
        }),
      );
      const ackReply = this.consumeAckCooldown(event.authorId)
        ? "Your DM opt-in request is queued for operator approval. Send `!optout` anytime to cancel."
        : undefined;
      return {
        ...base,
        outcome: "optin_queued_pending",
        ...(ackReply !== undefined ? { ackReply } : {}),
      };
    }

    // Regular DM message: only record unread cursor for approved users (silent ignore for everyone else).
    if (existingUser === undefined) {
      return { ...base, outcome: "ignored_unapproved" };
    }
    if (existingUser.channelId !== undefined && existingUser.channelId !== event.channelId) {
      return { ...base, outcome: "ignored_unapproved" };
    }

    const { state: inbox } = loadDmInbox(this.inboxPath);
    saveDmInbox(
      this.inboxPath,
      recordIncomingApprovedDm(inbox, {
        userId: event.authorId,
        username: event.authorUsername,
        globalName: event.authorGlobalName,
        channelId: event.channelId,
        messageId: event.messageId,
        messageTimestamp: event.timestamp,
        nowIso,
      }),
    );

    return { ...base, outcome: "recorded_unread" };
  }
}

export function approveDmRequest(params: {
  readonly policyPath: string;
  readonly inboxPath: string;
  readonly userId: string;
  readonly mode?: DmAccessMode | undefined;
  readonly label?: string | undefined;
  readonly note?: string | undefined;
  readonly channelId?: string | undefined;
  readonly nowIso?: string | undefined;
}): {
  readonly userId: string;
  readonly mode: DmAccessMode;
  readonly channelId?: string | undefined;
  readonly dmsEnabled: boolean;
  readonly inboxEntry: DmInboxEntry;
} {
  assertSnowflake(params.userId, "user_id");
  if (params.channelId !== undefined) {
    assertSnowflake(params.channelId, "channel_id");
  }
  const nowIso = params.nowIso ?? new Date().toISOString();
  const { policy } = loadConnectorPolicy(params.policyPath);
  const { state: inbox } = loadDmInbox(params.inboxPath);
  const existingPolicy = policy.dms.users[params.userId];
  const existingInbox = inbox.entries[params.userId];

  const mode = params.mode ?? existingPolicy?.mode ?? policy.dms.defaultApprovedMode;
  const channelId = params.channelId ?? existingPolicy?.channelId ?? existingInbox?.channelId;
  const label = params.label ?? existingPolicy?.label ?? existingInbox?.username;
  const note = params.note ?? existingPolicy?.note ?? existingInbox?.requestNote;
  const optedInAt = existingPolicy?.optedInAt ?? nowIso;

  const nextPolicy: ConnectorPolicy = {
    ...policy,
    dms: {
      ...policy.dms,
      users: {
        ...policy.dms.users,
        [params.userId]: {
          mode,
          ...(channelId !== undefined ? { channelId } : {}),
          ...(label !== undefined ? { label } : {}),
          ...(note !== undefined ? { note } : {}),
          optedInAt,
        },
      },
      denyUsers: policy.dms.denyUsers.filter((id) => id !== params.userId),
    },
  };
  saveConnectorPolicy(params.policyPath, nextPolicy);

  const nextInbox = markDmApprovedInInbox(inbox, {
    userId: params.userId,
    username: existingInbox?.username ?? label,
    globalName: existingInbox?.globalName,
    channelId,
    optedInAt,
    nowIso,
  });
  saveDmInbox(params.inboxPath, nextInbox);

  return {
    userId: params.userId,
    mode,
    ...(channelId !== undefined ? { channelId } : {}),
    dmsEnabled: nextPolicy.dms.enabled,
    inboxEntry: nextInbox.entries[params.userId]!,
  };
}

export function rejectDmRequest(params: {
  readonly policyPath: string;
  readonly inboxPath: string;
  readonly userId: string;
  readonly deny?: boolean | undefined;
  readonly nowIso?: string | undefined;
}): {
  readonly userId: string;
  readonly rejected: true;
  readonly denied: boolean;
} {
  assertSnowflake(params.userId, "user_id");
  const nowIso = params.nowIso ?? new Date().toISOString();
  const { policy } = loadConnectorPolicy(params.policyPath);
  const { state: inbox } = loadDmInbox(params.inboxPath);

  const nextUsers = { ...policy.dms.users };
  const hadUser = nextUsers[params.userId] !== undefined;
  delete nextUsers[params.userId];
  const denySet = new Set(policy.dms.denyUsers);
  if (params.deny === true) {
    denySet.add(params.userId);
  }
  if (hadUser || params.deny === true) {
    saveConnectorPolicy(params.policyPath, {
      ...policy,
      dms: {
        ...policy.dms,
        users: nextUsers,
        denyUsers: [...denySet],
      },
    });
  }

  const nextInbox = markDmStatusInInbox(inbox, params.userId, "rejected", nowIso);
  saveDmInbox(params.inboxPath, nextInbox);

  return {
    userId: params.userId,
    rejected: true,
    denied: params.deny === true,
  };
}

export function markDmConversationRead(params: {
  readonly inboxPath: string;
  readonly userId: string;
  readonly nowIso?: string | undefined;
}): { readonly userId: string; readonly updated: boolean; readonly unreadCount: number } {
  assertSnowflake(params.userId, "user_id");
  const { state: inbox } = loadDmInbox(params.inboxPath);
  const res = markDmReadInInbox(inbox, params.userId, params.nowIso);
  if (res.updated) {
    saveDmInbox(params.inboxPath, res.state);
  }
  return {
    userId: params.userId,
    updated: res.updated,
    unreadCount: res.state.entries[params.userId]?.unreadCount ?? 0,
  };
}
