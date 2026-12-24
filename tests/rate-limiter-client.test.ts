// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";

import { DiscordRestClient, NonBotTokenError, type FetchLike } from "../src/discord/client.ts";
import { DiscordRateLimiter, RateLimitCircuitOpenError } from "../src/discord/rate-limiter.ts";

describe("DiscordRateLimiter", () => {
  test("enforces proactive per-route bucket waits, global 429 pauses, and LRU ceiling", async () => {
    let clock = 10_000;
    const sleeps: number[] = [];
    const rl = new DiscordRateLimiter({
      maxBuckets: 16,
      jitterMs: 10,
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
    });

    await rl.waitBeforeRequest("GET:/channels/{id}/messages::111");
    rl.recordResponse(
      "GET:/channels/{id}/messages::111",
      200,
      new Headers({
        "x-ratelimit-bucket": "abc123",
        "x-ratelimit-remaining": "0",
        "x-ratelimit-reset-after": "1.2",
      }),
    );

    await rl.waitBeforeRequest("GET:/channels/{id}/messages::111");
    expect(sleeps[0]).toBe(1210);

    // Global 429 pauses unrelated routes too
    const outcome = rl.recordResponse(
      "GET:/channels/{id}/messages::222",
      429,
      new Headers({ "x-ratelimit-scope": "global", "retry-after": "2" }),
      2,
      true,
    );
    expect(outcome.shouldRetry429).toBe(true);
    expect(outcome.scope).toBe("global");

    await rl.waitBeforeRequest("GET:/users/@me/guilds::global");
    expect(sleeps[1]).toBeGreaterThanOrEqual(2000);

    // Fill past maxBuckets=16 and confirm LRU stays bounded
    for (let i = 0; i < 30; i += 1) {
      rl.recordResponse(
        `GET:/channels/{id}/messages::${i}`,
        200,
        new Headers({
          "x-ratelimit-bucket": `b_${i}`,
          "x-ratelimit-remaining": "5",
          "x-ratelimit-reset-after": "1",
        }),
      );
    }
    expect(rl.getSnapshot().trackedBuckets).toBeLessThanOrEqual(16);
  });

  test("trips immediate circuit breaker on 401 and ignores shared 429 for invalid count", () => {
    const rl = new DiscordRateLimiter({ maxInvalidRequestsPer10Min: 5 });

    // Shared 429 must not increment invalid counter
    rl.recordResponse(
      "GET:/x::1",
      429,
      new Headers({ "x-ratelimit-scope": "shared", "retry-after": "0.5" }),
      0.5,
      false,
    );
    expect(rl.getSnapshot().recentInvalidRequests).toBe(0);

    // 401 trips immediately
    rl.recordResponse("GET:/users/@me::global", 401, new Headers());
    expect(() => rl.assertCircuitClosed()).toThrow(RateLimitCircuitOpenError);
  });
});

describe("DiscordRestClient", () => {
  const botToken = "MTIzNDU2Nzg5MDEyMzQ1Njc4.AbCdEf.0123456789abcdef0123456789abcdef0123";

  test("rejects non-bot user tokens (bot !== true) fail-closed", async () => {
    const fetchMock: FetchLike = async () =>
      new Response(JSON.stringify({ id: "111", username: "human", bot: false }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    const client = new DiscordRestClient({ token: botToken, fetchImpl: fetchMock });
    await expect(client.verifyBotIdentity()).rejects.toThrow(NonBotTokenError);
  });

  test("retries 429 and 503 with zero sleeps via mock clock and never leaks token on error", async () => {
    let calls = 0;
    const fetchMock: FetchLike = async (input) => {
      const url = String(input);
      if (url.endsWith("/users/@me")) {
        return new Response(JSON.stringify({ id: "999", username: "agyis-bot", bot: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      calls += 1;
      if (calls === 1) {
        return new Response(
          JSON.stringify({ message: "rate limited", retry_after: 0.1, global: false }),
          {
            status: 429,
            headers: { "x-ratelimit-bucket": "m1", "x-ratelimit-scope": "user" },
          },
        );
      }
      if (calls === 2) {
        return new Response(JSON.stringify({ message: "upstream 503" }), { status: 503 });
      }
      return new Response(JSON.stringify([{ id: "100000000000000001", name: "Guild" }]), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const client = new DiscordRestClient({
      token: botToken,
      fetchImpl: fetchMock,
      rateLimiterOptions: { sleep: async () => {}, jitterMs: 0 },
    });

    const res = await client.requestJson({
      method: "GET",
      path: "/users/@me/guilds",
      routeTemplate: "/users/@me/guilds",
    });
    expect(Array.isArray(res)).toBe(true);
    expect(calls).toBe(3);

    // Ensure token echoed in an API error is redacted
    const leakingClient = new DiscordRestClient({
      token: botToken,
      fetchImpl: async (input) => {
        if (String(input).endsWith("/users/@me")) {
          return new Response(JSON.stringify({ id: "999", username: "bot", bot: true }), {
            status: 200,
          });
        }
        return new Response(JSON.stringify({ message: `bad header Bot ${botToken}` }), {
          status: 400,
        });
      },
      rateLimiterOptions: { sleep: async () => {} },
    });

    try {
      await leakingClient.requestJson({
        method: "GET",
        path: "/bad",
        routeTemplate: "/bad",
      });
      expect.unreachable("Expected DiscordApiError");
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      expect(msg).not.toContain(botToken);
      expect(msg).toContain("[REDACTED_DISCORD_TOKEN]");
    }
  });
});
