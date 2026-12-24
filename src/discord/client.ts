// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import type { DiscordUser } from "./types.ts";
import { isRecord, parseDiscordUser } from "./validation.ts";
import { DiscordRateLimiter, type RateLimiterOptions, type RateLimitSnapshot } from "./rate-limiter.ts";
import { formatSafeError } from "../security/redaction.ts";

export const DISCORD_API_BASE = "https://discord.com/api/v10";
export const CONNECTOR_USER_AGENT =
  "AgyisDiscordConnector (https://github.com/agyis-labs/discord-connector, 0.1.0)";

export class DiscordApiError extends Error {
  readonly status: number;
  readonly discordCode?: number | undefined;
  readonly retryAfterSec?: number | undefined;

  constructor(
    status: number,
    message: string,
    discordCode?: number,
    retryAfterSec?: number,
    extraSecrets?: readonly string[],
  ) {
    super(formatSafeError(message, { extraSecrets }));
    this.name = "DiscordApiError";
    this.status = status;
    this.discordCode = discordCode;
    this.retryAfterSec = retryAfterSec;
  }
}

export class NonBotTokenError extends Error {
  readonly code = "NON_BOT_TOKEN";
  constructor() {
    super(
      "Refusing non-bot Discord token (GET /users/@me returned bot !== true). Self-bot / user tokens violate Discord Terms of Service and are strictly unsupported.",
    );
    this.name = "NonBotTokenError";
  }
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface DiscordClientOptions {
  readonly token: string;
  readonly baseUrl?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxRetries?: number | undefined;
  readonly fetchImpl?: FetchLike | undefined;
  readonly rateLimiter?: DiscordRateLimiter | undefined;
  readonly rateLimiterOptions?: RateLimiterOptions | undefined;
}

export interface MultipartFileEntry {
  readonly filename: string;
  readonly bytes: Uint8Array;
  readonly contentType?: string | undefined;
}

export interface RequestOptions {
  readonly method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | undefined;
  readonly path: string;
  readonly routeTemplate: string;
  readonly majorParam?: string | undefined;
  readonly query?: Readonly<Record<string, string | number | undefined>> | undefined;
  readonly body?: unknown;
  readonly files?: readonly MultipartFileEntry[] | undefined;
  readonly skipBotCheck?: boolean | undefined;
}

export class DiscordRestClient {
  private readonly token: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly fetchImpl: FetchLike;
  private readonly rateLimiter: DiscordRateLimiter;
  private verifiedBotUser: DiscordUser | undefined;

  constructor(options: DiscordClientOptions) {
    this.token = options.token;
    this.baseUrl = (options.baseUrl ?? DISCORD_API_BASE).replace(/\/+$/, "");
    this.timeoutMs = Math.max(1000, options.timeoutMs ?? 15_000);
    this.maxRetries = Math.max(0, options.maxRetries ?? 3);
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.rateLimiter = options.rateLimiter ?? new DiscordRateLimiter(options.rateLimiterOptions);
  }

  async verifyBotIdentity(forceRefresh = false): Promise<DiscordUser> {
    if (!forceRefresh && this.verifiedBotUser !== undefined) {
      return this.verifiedBotUser;
    }
    const raw = await this.requestJson({
      method: "GET",
      path: "/users/@me",
      routeTemplate: "/users/@me",
      skipBotCheck: true,
    });
    const user = parseDiscordUser(raw);
    if (!user.bot) {
      throw new NonBotTokenError();
    }
    this.verifiedBotUser = user;
    return user;
  }

  getRateLimitSnapshot(): RateLimitSnapshot {
    return this.rateLimiter.getSnapshot();
  }

  async requestJson(options: RequestOptions): Promise<unknown> {
    if (!options.skipBotCheck && this.verifiedBotUser === undefined) {
      await this.verifyBotIdentity();
    }

    const method = options.method ?? "GET";
    const isIdempotentMethod = method !== "POST";
    const routeKey = `${method}:${options.routeTemplate}::${options.majorParam ?? "global"}`;
    const url = new URL(`${this.baseUrl}${options.path}`);
    if (options.query !== undefined) {
      for (const [k, v] of Object.entries(options.query)) {
        if (v !== undefined) {
          url.searchParams.set(k, String(v));
        }
      }
    }

    let rateLimitAttempts = 0;
    let transientAttempts = 0;

    for (;;) {
      await this.rateLimiter.waitBeforeRequest(routeKey);

      const headers = new Headers({
        Authorization: `Bot ${this.token}`,
        "User-Agent": CONNECTOR_USER_AGENT,
        Accept: "application/json",
      });
      let payloadBody: string | FormData | undefined;
      if (options.files !== undefined && options.files.length > 0) {
        const form = new FormData();
        if (options.body !== undefined) {
          form.append("payload_json", JSON.stringify(options.body));
        }
        for (let idx = 0; idx < options.files.length; idx += 1) {
          const f = options.files[idx]!;
          const copy = new Uint8Array(f.bytes.byteLength);
          copy.set(f.bytes);
          const blob = new Blob([copy.buffer], {
            type: f.contentType ?? "application/octet-stream",
          });
          form.append(`files[${idx}]`, blob, f.filename);
        }
        payloadBody = form;
      } else if (options.body !== undefined) {
        headers.set("Content-Type", "application/json");
        payloadBody = JSON.stringify(options.body);
      }

      let response: Response;
      let rawText = "";
      try {
        response = await this.fetchImpl(url, {
          method,
          headers,
          redirect: "error",
          ...(payloadBody !== undefined ? { body: payloadBody } : {}),
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (response.status !== 204) {
          rawText = await response.text();
        }
      } catch (error) {
        if (isIdempotentMethod && transientAttempts < this.maxRetries) {
          transientAttempts += 1;
          const backoffMs = Math.min(15_000, 500 * 2 ** (transientAttempts - 1));
          await this.rateLimiter.waitForRetry(backoffMs);
          continue;
        }
        throw new DiscordApiError(
          0,
          `Discord REST network error on ${method} ${options.routeTemplate}: ${formatSafeError(error, { extraSecrets: [this.token] })}`,
          undefined,
          undefined,
          [this.token],
        );
      }

      let parsedBody: unknown = undefined;
      if (response.status !== 204 && rawText.length > 0) {
        try {
          parsedBody = JSON.parse(rawText);
        } catch (error) {
          void error;
          parsedBody = { message: rawText.slice(0, 300) };
        }
      }

      const retryAfterBody =
        isRecord(parsedBody) && typeof parsedBody["retry_after"] === "number"
          ? parsedBody["retry_after"]
          : undefined;
      const globalBody =
        isRecord(parsedBody) && typeof parsedBody["global"] === "boolean"
          ? parsedBody["global"]
          : undefined;

      const rlOutcome = this.rateLimiter.recordResponse(
        routeKey,
        response.status,
        response.headers,
        retryAfterBody,
        globalBody,
      );

      if (response.ok) {
        return parsedBody;
      }

      // recordResponse already updated globalPausedUntilMs or bucket resetAtMs; next loop's waitBeforeRequest sleeps once.
      if (rlOutcome.shouldRetry429 && rateLimitAttempts < this.maxRetries + 1) {
        rateLimitAttempts += 1;
        this.rateLimiter.assertCircuitClosed();
        continue;
      }

      if (
        isIdempotentMethod &&
        response.status >= 500 &&
        response.status < 600 &&
        transientAttempts < this.maxRetries
      ) {
        transientAttempts += 1;
        const backoffMs = Math.min(15_000, 500 * 2 ** (transientAttempts - 1));
        await this.rateLimiter.waitForRetry(backoffMs);
        continue;
      }

      const apiMsg =
        isRecord(parsedBody) && typeof parsedBody["message"] === "string"
          ? parsedBody["message"]
          : `HTTP ${response.status} ${response.statusText}`;
      const apiCode =
        isRecord(parsedBody) && typeof parsedBody["code"] === "number"
          ? parsedBody["code"]
          : undefined;

      throw new DiscordApiError(
        response.status,
        `Discord API error (${response.status}) on ${method} ${options.routeTemplate}: ${apiMsg}`,
        apiCode,
        retryAfterBody,
        [this.token],
      );
    }
  }
}
