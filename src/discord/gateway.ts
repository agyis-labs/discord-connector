// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { formatSafeError } from "../security/redaction.ts";
import type { DiscordRestClient } from "./client.ts";
import {
  DmConsentProcessor,
  type IncomingGatewayDmEvent,
  type ProcessedDmEventResult,
} from "./dm-optin.ts";
import { isRecord, isValidSnowflake } from "./validation.ts";

export const DISCORD_GATEWAY_INTENTS = {
  DIRECT_MESSAGES: 1 << 12,
} as const;

const GATEWAY_OPCODES = {
  DISPATCH: 0,
  HEARTBEAT: 1,
  IDENTIFY: 2,
  RESUME: 6,
  RECONNECT: 7,
  INVALID_SESSION: 9,
  HELLO: 10,
  HEARTBEAT_ACK: 11,
} as const;

const FATAL_CLOSE_CODES: ReadonlySet<number> = new Set([
  4004, // Authentication failed
  4010, // Invalid shard
  4011, // Sharding required
  4012, // Invalid API version
  4013, // Invalid intent(s)
  4014, // Disallowed intent(s)
]);

export interface GatewaySocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { readonly data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: { readonly code?: number | undefined; readonly reason?: string | undefined }) => void) | null;
}

export type GatewayWebSocketFactory = (url: string) => GatewaySocketLike;

export interface GatewayLifecycleEvent {
  readonly type:
    | "connecting"
    | "ready"
    | "resumed"
    | "reconnecting"
    | "dm_processed"
    | "ack_failed"
    | "warning"
    | "stopped";
  readonly detail: string;
  readonly data?: Readonly<Record<string, unknown>> | undefined;
}

export interface DmGatewayOptions {
  readonly token: string;
  readonly client: DiscordRestClient;
  readonly onDmMessage: (event: IncomingGatewayDmEvent) => Promise<void> | void;
  readonly onLifecycle?: ((event: GatewayLifecycleEvent) => void) | undefined;
  readonly webSocketFactory?: GatewayWebSocketFactory | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly random?: (() => number) | undefined;
  readonly baseReconnectDelayMs?: number | undefined;
  readonly maxReconnectDelayMs?: number | undefined;
}

function normalizeGatewayUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "wss:") {
    throw new Error(`Refusing non-WSS Discord Gateway URL protocol: ${parsed.protocol}`);
  }
  if (!parsed.searchParams.has("v")) {
    parsed.searchParams.set("v", "10");
  }
  if (!parsed.searchParams.has("encoding")) {
    parsed.searchParams.set("encoding", "json");
  }
  return parsed.toString();
}

export function parseGatewayDmCreate(data: unknown): IncomingGatewayDmEvent | null {
  if (!isRecord(data)) return null;
  // Strictly ignore guild messages; only process direct messages (no guild_id).
  if (data["guild_id"] !== undefined && data["guild_id"] !== null) {
    return null;
  }
  const messageId = typeof data["id"] === "string" ? data["id"] : undefined;
  const channelId = typeof data["channel_id"] === "string" ? data["channel_id"] : undefined;
  const author = isRecord(data["author"]) ? data["author"] : undefined;
  const authorId = author && typeof author["id"] === "string" ? author["id"] : undefined;
  if (
    messageId === undefined ||
    channelId === undefined ||
    authorId === undefined ||
    !isValidSnowflake(messageId) ||
    !isValidSnowflake(channelId) ||
    !isValidSnowflake(authorId)
  ) {
    return null;
  }
  const authorUsername = typeof author?.["username"] === "string" ? author["username"] : undefined;
  const authorGlobalName =
    typeof author?.["global_name"] === "string" ? author["global_name"] : undefined;
  const authorBot = typeof author?.["bot"] === "boolean" ? author["bot"] : false;
  const content = typeof data["content"] === "string" ? data["content"] : "";
  const timestamp = typeof data["timestamp"] === "string" ? data["timestamp"] : undefined;

  return {
    messageId,
    channelId,
    authorId,
    ...(authorUsername !== undefined ? { authorUsername } : {}),
    ...(authorGlobalName !== undefined ? { authorGlobalName } : {}),
    authorBot,
    content,
    ...(timestamp !== undefined ? { timestamp } : {}),
  };
}

function defaultWebSocketFactory(url: string): GatewaySocketLike {
  if (typeof globalThis.WebSocket !== "function") {
    throw new Error("Native WebSocket is unavailable in this runtime (requires Bun >= 1.2 or Node >= 22.5).");
  }
  return new globalThis.WebSocket(url) as unknown as GatewaySocketLike;
}

export class DiscordDmGateway {
  private readonly token: string;
  private readonly client: DiscordRestClient;
  private readonly onDmMessage: (event: IncomingGatewayDmEvent) => Promise<void> | void;
  private readonly onLifecycle?: ((event: GatewayLifecycleEvent) => void) | undefined;
  private readonly webSocketFactory: GatewayWebSocketFactory;
  private readonly random: () => number;
  private readonly baseReconnectDelayMs: number;
  private readonly maxReconnectDelayMs: number;

  private ws: GatewaySocketLike | null = null;
  private heartbeatTimeout: ReturnType<typeof setTimeout> | null = null;
  private heartbeatInterval: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  private seq: number | null = null;
  private sessionId: string | null = null;
  private resumeGatewayUrl: string | null = null;
  private initialGatewayUrl: string | null = null;
  private awaitingAck = false;
  private reconnectAttempts = 0;
  private stopped = false;

  private finishResolve: (() => void) | null = null;
  private finishReject: ((err: Error) => void) | null = null;
  private abortListener: (() => void) | null = null;
  private readonly signal?: AbortSignal | undefined;

  constructor(options: DmGatewayOptions) {
    this.token = options.token;
    this.client = options.client;
    this.onDmMessage = options.onDmMessage;
    this.onLifecycle = options.onLifecycle;
    this.webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.signal = options.signal;
    this.random = options.random ?? (() => Math.random());
    this.baseReconnectDelayMs = Math.max(100, options.baseReconnectDelayMs ?? 1_000);
    this.maxReconnectDelayMs = Math.max(this.baseReconnectDelayMs, options.maxReconnectDelayMs ?? 30_000);
  }

  private emit(event: GatewayLifecycleEvent): void {
    this.onLifecycle?.(event);
  }

  private clearHeartbeatTimers(): void {
    if (this.heartbeatTimeout !== null) {
      clearTimeout(this.heartbeatTimeout);
      this.heartbeatTimeout = null;
    }
    if (this.heartbeatInterval !== null) {
      clearInterval(this.heartbeatInterval);
      this.heartbeatInterval = null;
    }
  }

  private clearAllTimers(): void {
    this.clearHeartbeatTimers();
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private sendJson(payload: Record<string, unknown>): void {
    if (this.ws === null || this.ws.readyState !== 1) return;
    this.ws.send(JSON.stringify(payload));
  }

  private sendHeartbeat(): void {
    if (this.ws === null || this.ws.readyState !== 1) return;
    if (this.awaitingAck) {
      this.emit({ type: "warning", detail: "Missed Gateway HEARTBEAT_ACK; closing to reconnect." });
      this.ws.close(4000, "heartbeat_timeout");
      return;
    }
    this.awaitingAck = true;
    this.sendJson({ op: GATEWAY_OPCODES.HEARTBEAT, d: this.seq });
  }

  private startHeartbeat(intervalMs: number): void {
    this.clearHeartbeatTimers();
    this.awaitingAck = false;
    const clampedMs = Math.max(1_000, intervalMs);
    const jitterMs = Math.max(50, Math.floor(clampedMs * Math.min(0.95, Math.max(0.05, this.random()))));
    this.heartbeatTimeout = setTimeout(() => {
      this.heartbeatTimeout = null;
      this.sendHeartbeat();
      this.heartbeatInterval = setInterval(() => {
        this.sendHeartbeat();
      }, clampedMs);
    }, jitterMs);
  }

  private sendIdentifyOrResume(): void {
    if (this.sessionId !== null && this.seq !== null) {
      this.sendJson({
        op: GATEWAY_OPCODES.RESUME,
        d: {
          token: this.token,
          session_id: this.sessionId,
          seq: this.seq,
        },
      });
      return;
    }
    this.sendJson({
      op: GATEWAY_OPCODES.IDENTIFY,
      d: {
        token: this.token,
        intents: DISCORD_GATEWAY_INTENTS.DIRECT_MESSAGES,
        properties: {
          os: process.platform,
          browser: "agyis-dc",
          device: "agyis-dc",
        },
      },
    });
  }

  private handlePayload(rawData: unknown): void {
    let parsed: unknown;
    try {
      const text = typeof rawData === "string" ? rawData : String(rawData);
      parsed = JSON.parse(text);
    } catch (error) {
      this.emit({ type: "warning", detail: `Invalid Gateway JSON frame: ${formatSafeError(error)}` });
      return;
    }
    if (!isRecord(parsed)) return;

    const op = typeof parsed["op"] === "number" ? parsed["op"] : -1;
    const seq = typeof parsed["s"] === "number" ? parsed["s"] : null;
    if (seq !== null) {
      this.seq = seq;
    }
    const eventName = typeof parsed["t"] === "string" ? parsed["t"] : null;
    const data = parsed["d"];

    switch (op) {
      case GATEWAY_OPCODES.HELLO: {
        const interval = isRecord(data) && typeof data["heartbeat_interval"] === "number"
          ? data["heartbeat_interval"]
          : 41_250;
        this.startHeartbeat(interval);
        this.sendIdentifyOrResume();
        return;
      }

      case GATEWAY_OPCODES.HEARTBEAT: {
        this.sendJson({ op: GATEWAY_OPCODES.HEARTBEAT, d: this.seq });
        return;
      }

      case GATEWAY_OPCODES.HEARTBEAT_ACK: {
        this.awaitingAck = false;
        return;
      }

      case GATEWAY_OPCODES.RECONNECT: {
        this.emit({ type: "reconnecting", detail: "Discord Gateway requested RECONNECT (op 7)." });
        this.ws?.close(4000, "reconnect_requested");
        return;
      }

      case GATEWAY_OPCODES.INVALID_SESSION: {
        const resumable = data === true;
        if (!resumable) {
          this.sessionId = null;
          this.resumeGatewayUrl = null;
          this.seq = null;
        }
        this.emit({
          type: "reconnecting",
          detail: `Discord Gateway INVALID_SESSION (resumable=${String(resumable)}).`,
        });
        this.ws?.close(4000, "invalid_session");
        return;
      }

      case GATEWAY_OPCODES.DISPATCH: {
        if (eventName === "READY" && isRecord(data)) {
          this.reconnectAttempts = 0;
          this.sessionId = typeof data["session_id"] === "string" ? data["session_id"] : null;
          const resumeRaw =
            typeof data["resume_gateway_url"] === "string" ? data["resume_gateway_url"] : null;
          if (resumeRaw !== null) {
            try {
              this.resumeGatewayUrl = normalizeGatewayUrl(resumeRaw);
            } catch (error) {
              this.emit({
                type: "warning",
                detail: `Ignoring invalid resume_gateway_url: ${formatSafeError(error)}`,
              });
            }
          }
          const userObj = isRecord(data["user"]) ? data["user"] : undefined;
          const username = userObj && typeof userObj["username"] === "string" ? userObj["username"] : "bot";
          this.emit({
            type: "ready",
            detail: `Gateway READY as ${username} (intent=DIRECT_MESSAGES).`,
          });
          return;
        }

        if (eventName === "RESUMED") {
          this.reconnectAttempts = 0;
          this.emit({ type: "resumed", detail: "Gateway session resumed." });
          return;
        }

        if (eventName === "MESSAGE_CREATE") {
          const dmEvent = parseGatewayDmCreate(data);
          if (dmEvent !== null) {
            Promise.resolve(this.onDmMessage(dmEvent)).catch((error) => {
              this.emit({
                type: "warning",
                detail: `Failed to process incoming DM event: ${formatSafeError(error)}`,
              });
            });
          }
        }
      }
    }
  }

  private scheduleReconnect(): void {
    if (this.stopped) return;
    this.reconnectAttempts += 1;
    const expDelay = Math.min(
      this.maxReconnectDelayMs,
      this.baseReconnectDelayMs * 2 ** Math.min(this.reconnectAttempts - 1, 8),
    );
    this.emit({
      type: "reconnecting",
      detail: `Reconnecting to Discord Gateway in ${expDelay}ms (attempt ${this.reconnectAttempts}).`,
    });
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.stopped) {
        this.connectSocket();
      }
    }, expDelay);
  }

  private connectSocket(): void {
    if (this.stopped) return;
    const url = this.resumeGatewayUrl ?? this.initialGatewayUrl;
    if (url === null) return;

    this.emit({ type: "connecting", detail: "Connecting to Discord Gateway v10 (DIRECT_MESSAGES)..." });
    const socket = this.webSocketFactory(url);
    this.ws = socket;

    socket.onmessage = (event) => {
      this.handlePayload(event.data);
    };

    socket.onerror = () => {
      this.emit({ type: "warning", detail: "Discord Gateway WebSocket encountered a transport error." });
    };

    socket.onclose = (event) => {
      this.clearHeartbeatTimers();
      this.ws = null;
      if (this.stopped) {
        this.finishResolve?.();
        return;
      }
      const code = typeof event.code === "number" ? event.code : 1006;
      if (FATAL_CLOSE_CODES.has(code)) {
        this.stopped = true;
        this.clearAllTimers();
        this.detachAbortListener();
        const err = new Error(
          `Discord Gateway closed with fatal code ${code} (${event.reason ?? "fatal_error"}). Check bot token and intents.`,
        );
        this.finishReject?.(err);
        return;
      }
      this.scheduleReconnect();
    };
  }

  private detachAbortListener(): void {
    if (this.signal !== undefined && this.abortListener !== null) {
      this.signal.removeEventListener("abort", this.abortListener);
      this.abortListener = null;
    }
  }

  async start(): Promise<void> {
    if (this.stopped) return;
    // Always verify bot=true before opening a Gateway connection.
    await this.client.verifyBotIdentity();
    const rawGateway = await this.client.requestJson({
      method: "GET",
      path: "/gateway/bot",
      routeTemplate: "/gateway/bot",
    });
    if (!isRecord(rawGateway) || typeof rawGateway["url"] !== "string") {
      throw new Error("Discord GET /gateway/bot did not return a valid Gateway URL.");
    }
    this.initialGatewayUrl = normalizeGatewayUrl(rawGateway["url"]);

    return new Promise<void>((resolve, reject) => {
      this.finishResolve = resolve;
      this.finishReject = reject;

      if (this.signal !== undefined) {
        if (this.signal.aborted) {
          this.stop();
          resolve();
          return;
        }
        this.abortListener = () => {
          this.stop();
        };
        this.signal.addEventListener("abort", this.abortListener, { once: true });
      }

      this.connectSocket();
    });
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    this.clearAllTimers();
    this.detachAbortListener();
    const active = this.ws;
    this.ws = null;
    if (active !== null) {
      try {
        active.close(1000, "operator_shutdown");
      } catch (error) {
        void error;
      }
    }
    this.emit({ type: "stopped", detail: "Discord DM Gateway listener stopped." });
    this.finishResolve?.();
  }
}

export interface RunDmListenerOptions {
  readonly token: string;
  readonly client: DiscordRestClient;
  readonly policyPath: string;
  readonly inboxPath: string;
  readonly autoAck?: boolean | undefined;
  readonly onEvent?: ((event: GatewayLifecycleEvent) => void) | undefined;
  readonly onProcessed?: ((result: ProcessedDmEventResult) => void) | undefined;
  readonly webSocketFactory?: GatewayWebSocketFactory | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly now?: (() => number) | undefined;
}

export function createDmGatewayListener(options: RunDmListenerOptions): DiscordDmGateway {
  const processor = new DmConsentProcessor({
    policyPath: options.policyPath,
    inboxPath: options.inboxPath,
    now: options.now,
  });
  const autoAck = options.autoAck ?? true;

  return new DiscordDmGateway({
    token: options.token,
    client: options.client,
    webSocketFactory: options.webSocketFactory,
    signal: options.signal,
    onLifecycle: options.onEvent,
    onDmMessage: async (dmEvent) => {
      const result = processor.processIncomingDm(dmEvent);
      options.onProcessed?.(result);
      options.onEvent?.({
        type: "dm_processed",
        detail: `DM event from user ${result.userId}: ${result.outcome}`,
        data: {
          outcome: result.outcome,
          userId: result.userId,
          channelId: result.channelId,
          messageId: result.messageId,
        },
      });

      if (autoAck && result.ackReply !== undefined) {
        try {
          await options.client.requestJson({
            method: "POST",
            path: `/channels/${result.channelId}/messages`,
            routeTemplate: "/channels/{channel.id}/messages",
            majorParam: result.channelId,
            body: {
              content: result.ackReply,
              allowed_mentions: { parse: [] },
            },
          });
        } catch (error) {
          options.onEvent?.({
            type: "ack_failed",
            detail: `Failed to send DM opt-in/opt-out ack to user ${result.userId}: ${formatSafeError(error)}`,
          });
        }
      }
    },
  });
}
