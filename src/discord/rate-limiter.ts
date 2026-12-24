// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

export interface RateLimiterOptions {
  readonly globalLimitPerSec?: number | undefined;
  readonly maxBuckets?: number | undefined;
  readonly bucketIdleTtlMs?: number | undefined;
  readonly maxInvalidRequestsPer10Min?: number | undefined;
  readonly maxRetryAfterMs?: number | undefined;
  readonly jitterMs?: number | undefined;
  readonly now?: (() => number) | undefined;
  readonly sleep?: ((ms: number) => Promise<void>) | undefined;
}

export interface RateLimitSnapshot {
  readonly trackedBuckets: number;
  readonly trackedRoutes: number;
  readonly globalPausedUntil: number;
  readonly recentInvalidRequests: number;
  readonly authCircuitTripped: boolean;
}

interface BucketState {
  remaining: number;
  resetAtMs: number;
  lastUsedMs: number;
}

export class RateLimitCircuitOpenError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "RateLimitCircuitOpenError";
    this.code = code;
  }
}

const TEN_MINUTES_MS = 10 * 60 * 1000;
const DEFAULT_MAX_RETRY_AFTER_MS = 60_000;

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseHeaderFloat(headers: Headers, name: string): number | undefined {
  const raw = headers.get(name);
  if (raw === null) return undefined;
  const parsed = Number.parseFloat(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
}

function parseHeaderInt(headers: Headers, name: string): number | undefined {
  const raw = headers.get(name);
  if (raw === null) return undefined;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export class DiscordRateLimiter {
  private readonly globalLimitPerSec: number;
  private readonly maxBuckets: number;
  private readonly bucketIdleTtlMs: number;
  private readonly maxInvalidRequestsPer10Min: number;
  private readonly maxRetryAfterMs: number;
  private readonly jitterMs: number;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  private readonly routeToBucket = new Map<string, string>();
  private readonly buckets = new Map<string, BucketState>();
  private readonly globalTimestamps: number[] = [];
  private readonly invalidTimestamps: number[] = [];
  private globalPausedUntilMs = 0;
  private authCircuitTripped = false;

  constructor(options?: RateLimiterOptions) {
    this.globalLimitPerSec = Math.max(1, options?.globalLimitPerSec ?? 50);
    this.maxBuckets = Math.max(16, options?.maxBuckets ?? 256);
    this.bucketIdleTtlMs = Math.max(60_000, options?.bucketIdleTtlMs ?? TEN_MINUTES_MS);
    this.maxInvalidRequestsPer10Min = Math.max(5, options?.maxInvalidRequestsPer10Min ?? 50);
    this.maxRetryAfterMs = Math.max(1000, options?.maxRetryAfterMs ?? DEFAULT_MAX_RETRY_AFTER_MS);
    this.jitterMs = Math.max(0, options?.jitterMs ?? 50);
    this.now = options?.now ?? (() => Date.now());
    this.sleep = options?.sleep ?? defaultSleep;
  }

  assertCircuitClosed(): void {
    if (this.authCircuitTripped) {
      throw new RateLimitCircuitOpenError(
        "AUTH_CIRCUIT_OPEN",
        "Discord API auth circuit breaker tripped after HTTP 401. Verify your bot token before retrying.",
      );
    }
    this.pruneInvalidWindow();
    if (this.invalidTimestamps.length >= this.maxInvalidRequestsPer10Min) {
      throw new RateLimitCircuitOpenError(
        "INVALID_REQUEST_CIRCUIT_OPEN",
        `Discord invalid-request circuit breaker tripped (${this.invalidTimestamps.length} invalid responses in 10m) to protect against IP bans.`,
      );
    }
  }

  async waitBeforeRequest(routeKey: string): Promise<void> {
    this.assertCircuitClosed();
    this.evictStaleBuckets();

    // 1. Honor global 429 pause (while-loop handles early wakeup / concurrent waiters)
    for (let guard = 0; guard < 10; guard += 1) {
      const current = this.now();
      if (this.globalPausedUntilMs <= current) break;
      const delta = Math.min(this.maxRetryAfterMs, this.globalPausedUntilMs - current);
      await this.sleep(delta);
      this.assertCircuitClosed();
      if (this.now() <= current) break; // Non-advancing test clock guard
    }

    // 2. Enforce global 50 req/s rolling 1s window
    for (let guard = 0; guard < 10; guard += 1) {
      this.pruneGlobalWindow();
      if (this.globalTimestamps.length < this.globalLimitPerSec) break;
      const current = this.now();
      const oldest = this.globalTimestamps[0] ?? current;
      const waitMs = Math.max(1, oldest + 1000 - current);
      await this.sleep(waitMs);
      this.assertCircuitClosed();
      if (this.now() <= current) break;
    }

    // 3. Enforce per-route bucket reset and optimistically reserve one slot
    const bucketId = this.routeToBucket.get(routeKey);
    if (bucketId !== undefined) {
      for (let guard = 0; guard < 10; guard += 1) {
        const bucket = this.buckets.get(bucketId);
        if (bucket === undefined) break;
        const current = this.now();
        if (bucket.remaining > 0 || bucket.resetAtMs <= current) {
          if (bucket.remaining > 0) {
            bucket.remaining -= 1;
          }
          this.touchBucket(bucketId, bucket);
          break;
        }
        const delta = Math.min(this.maxRetryAfterMs, bucket.resetAtMs - current);
        await this.sleep(delta);
        this.assertCircuitClosed();
        if (this.now() <= current) break;
      }
    }

    this.globalTimestamps.push(this.now());
  }

  recordResponse(
    routeKey: string,
    status: number,
    headers: Headers,
    bodyRetryAfterSec?: number,
    bodyGlobal?: boolean,
  ): { readonly shouldRetry429: boolean; readonly retryDelayMs: number; readonly scope: string } {
    const nowMs = this.now();
    const scope = (headers.get("x-ratelimit-scope") ?? (bodyGlobal ? "global" : "user")).toLowerCase();

    if (status === 401) {
      this.authCircuitTripped = true;
      this.invalidTimestamps.push(nowMs);
      this.pruneInvalidWindow();
      return { shouldRetry429: false, retryDelayMs: 0, scope };
    }

    if (status === 403) {
      this.invalidTimestamps.push(nowMs);
      this.pruneInvalidWindow();
    }

    const bucketHash = headers.get("x-ratelimit-bucket");
    const remaining = parseHeaderInt(headers, "x-ratelimit-remaining");
    const resetAfterSec = parseHeaderFloat(headers, "x-ratelimit-reset-after");
    const major = routeKey.split("::")[1] ?? "global";

    if (bucketHash !== null && bucketHash.length > 0) {
      const scopedBucketKey = `${major}:${bucketHash}`;
      this.setRouteMapping(routeKey, scopedBucketKey);
      if (remaining !== undefined && resetAfterSec !== undefined) {
        const cappedResetMs = Math.min(
          this.maxRetryAfterMs,
          Math.ceil(resetAfterSec * 1000) + this.jitterMs,
        );
        this.setBucket(scopedBucketKey, {
          remaining,
          resetAtMs: nowMs + cappedResetMs,
          lastUsedMs: nowMs,
        });
      }
    }

    if (status === 429) {
      if (scope !== "shared") {
        this.invalidTimestamps.push(nowMs);
        this.pruneInvalidWindow();
      }
      const retryAfterHeader = parseHeaderFloat(headers, "retry-after");
      const rawSec =
        bodyRetryAfterSec !== undefined && Number.isFinite(bodyRetryAfterSec) && bodyRetryAfterSec >= 0
          ? bodyRetryAfterSec
          : retryAfterHeader ?? resetAfterSec ?? 1;
      const retryDelayMs = Math.min(
        this.maxRetryAfterMs,
        Math.max(100, Math.ceil(rawSec * 1000)) + this.jitterMs,
      );

      if (scope === "global" || bodyGlobal === true) {
        this.globalPausedUntilMs = Math.max(this.globalPausedUntilMs, nowMs + retryDelayMs);
      } else {
        const scopedBucketKey =
          bucketHash !== null && bucketHash.length > 0
            ? `${major}:${bucketHash}`
            : `route:${routeKey}`;
        this.setRouteMapping(routeKey, scopedBucketKey);
        this.setBucket(scopedBucketKey, {
          remaining: 0,
          resetAtMs: nowMs + retryDelayMs,
          lastUsedMs: nowMs,
        });
      }
      return { shouldRetry429: true, retryDelayMs, scope };
    }

    return { shouldRetry429: false, retryDelayMs: 0, scope };
  }

  async waitForRetry(delayMs: number): Promise<void> {
    this.assertCircuitClosed();
    await this.sleep(Math.min(this.maxRetryAfterMs, Math.max(0, delayMs)));
  }

  getSnapshot(): RateLimitSnapshot {
    this.pruneInvalidWindow();
    return {
      trackedBuckets: this.buckets.size,
      trackedRoutes: this.routeToBucket.size,
      globalPausedUntil: this.globalPausedUntilMs,
      recentInvalidRequests: this.invalidTimestamps.length,
      authCircuitTripped: this.authCircuitTripped,
    };
  }

  private pruneGlobalWindow(): void {
    const cutoff = this.now() - 1000;
    while (this.globalTimestamps.length > 0 && (this.globalTimestamps[0] ?? 0) <= cutoff) {
      this.globalTimestamps.shift();
    }
  }

  private pruneInvalidWindow(): void {
    const cutoff = this.now() - TEN_MINUTES_MS;
    while (this.invalidTimestamps.length > 0 && (this.invalidTimestamps[0] ?? 0) <= cutoff) {
      this.invalidTimestamps.shift();
    }
  }

  private touchBucket(bucketId: string, state: BucketState): void {
    state.lastUsedMs = this.now();
    this.buckets.delete(bucketId);
    this.buckets.set(bucketId, state);
  }

  private setBucket(bucketId: string, state: BucketState): void {
    this.buckets.delete(bucketId);
    this.buckets.set(bucketId, state);
    while (this.buckets.size > this.maxBuckets) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) break;
      this.buckets.delete(oldestKey);
    }
  }

  private setRouteMapping(routeKey: string, bucketId: string): void {
    this.routeToBucket.delete(routeKey);
    this.routeToBucket.set(routeKey, bucketId);
    while (this.routeToBucket.size > this.maxBuckets) {
      const oldestKey = this.routeToBucket.keys().next().value;
      if (oldestKey === undefined) break;
      this.routeToBucket.delete(oldestKey);
    }
  }

  private evictStaleBuckets(): void {
    const cutoff = this.now() - this.bucketIdleTtlMs;
    for (const [key, state] of this.buckets) {
      if (state.lastUsedMs < cutoff) {
        this.buckets.delete(key);
      }
    }
  }
}
