#!/usr/bin/env bun
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { resolveBotToken } from "../src/auth/secret-store.ts";
import { resolveConnectorPaths } from "../src/config/paths.ts";
import { loadConnectorPolicy } from "../src/config/policy.ts";
import { DiscordRestClient } from "../src/discord/client.ts";
import { listGuilds } from "../src/discord/reader.ts";
import { redactText } from "../src/security/redaction.ts";

if (process.env["DC_LIVE_SMOKE"] !== "1") {
  process.stderr.write("Skipping live smoke test. Set DC_LIVE_SMOKE=1 to run read-only live checks.\n");
  process.exit(0);
}

const { token, source } = resolveBotToken();
const client = new DiscordRestClient({ token });
const botUser = await client.verifyBotIdentity(true);
const paths = resolveConnectorPaths();
const { policy } = loadConnectorPolicy(paths.policyPath);
const guilds = await listGuilds(client, policy);

const payload = JSON.stringify({ source, botUser, guildCount: guilds.length });
if (payload.includes(token)) {
  throw new Error("SECURITY FAILURE: raw bot token appeared in smoke output!");
}
const red = redactText(payload);
process.stdout.write(`${red.text}\n`);
