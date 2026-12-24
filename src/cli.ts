#!/usr/bin/env bun
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { CliUsageError, parseCliArgs } from "./commands/args.ts";
import { dispatchCommand, PACKAGE_NAME, PACKAGE_VERSION } from "./commands/handlers.ts";
import { DisallowedTokenArgError, formatSafeError } from "./security/redaction.ts";

function printHelp(): void {
  process.stdout.write(
    [
      `${PACKAGE_NAME} ${PACKAGE_VERSION} (agyis-dc)`,
      "Independent, least-privilege, read-first connector built on Discord's official REST API v10 & stdio MCP server.",
      "",
      "Usage:",
      "  agyis-dc <command> [options]",
      "",
      "Commands:",
      "  status [--manifest] [--verify-auth] [--json]",
      "  invite --client-id <id> [--profile read|read-private-archives|reply|forum-write] [--guild <id>] [--json]",
      "  auth <set|check|clear> [--backend auto|keyring|file] [--json]   (auth set reads token from stdin)",
      "  policy <init|show|allow-channel|deny-channel|set-write|list-approved|check|set-dm|allow-dm|deny-dm|list-dms|check-dm> [options] [--json]",
      "  guilds [--json]",
      "  channels --guild <id> [--json]",
      "  threads --channel <id> [--max-pages <n>] [--include-all-private-archived] [--json]",
      "  messages --channel <id> [--limit <n>] [--before|after|around <id>] [--hydrate-replies] [--json]",
      "  message --channel <id> --message <id> [--json]",
      "  dm list [--unread-only] [--resolve] [--include-latest] [--write-only] [--max-users <n>] [--json]",
      "  dm requests [--status pending|approved|rejected|opted_out|all] [--unread-only] [--json]",
      "  dm approve --user <id> [--mode read|read_attachments|write_reply] [--label <t>] [--note <t>] [--json]",
      "  dm reject --user <id> [--deny] [--json]",
      "  dm mark-read --user <id> [--json]",
      "  dm read --user <id> [--limit <n>] [--before|after|around <id>] [--hydrate-replies] [--json]",
      "  dm query [--user <id>] [--contains <text>] [--from-user-only] [--unread-only] [--since <iso>] [--limit <n>] [--json]",
      "  dm reply --user <id> [--content <text>] [--reply-to <id>] [--embed-title <t>] [--split] [--attach <file>] [--enable-write] [--send] [--json]",
      "  dm listen [--no-auto-ack] [--inbox <path>]",
      "  attachments stage --channel <id> --message <id> --attachment <id> [--copy-to-browser-ref <dir>] [--json]",
      "  attachments prune [--json]",
      "  post --channel <id> [--content <text>] [--embed-title <t>] [--split] [--attach <file>] [--enable-write] [--send] [--json]",
      "  edit --channel <id> --message <id> [--content <text>] [--embed-title <t>] [--enable-write] [--send] [--json]",
      "  react --channel <id> --message <id> --emoji <e> [--enable-write] [--send] [--json]",
      "  forum-post --channel <id> --title <t> --content <text> [--tag <id>] [--embed-title <t>] [--attach <file>] [--enable-write] [--send] [--json]",
      "  create-thread --channel <id> --name <t> [--from-message <id>] [--enable-write] [--send] [--json]",
      "  mcp [--enable-write] [--policy <path>] [--staging-dir <dir>]",
      "  doctor [--verify-auth] [--json]",
      "",
      "Security invariants:",
      "  - Default invite permissions bitmask: 66560 (VIEW_CHANNEL | READ_MESSAGE_HISTORY).",
      "  - Passing --token / -t on CLI argv is blocked; use 'agyis-dc auth set' or DISCORD_BOT_TOKEN.",
      "  - Write commands default to dry-run and require policy.allowWrite + channel mode + --enable-write.",
    ].join("\n") + "\n",
  );
}

export async function runCli(argv: readonly string[]): Promise<number> {
  process.exitCode = 0;
  try {
    const parsed = parseCliArgs(argv);
    if (parsed.flags.has("--version") || parsed.flags.has("-v")) {
      process.stdout.write(`${PACKAGE_NAME} ${PACKAGE_VERSION}\n`);
      return 0;
    }
    const command = parsed.positionals[0];
    if (command === undefined || parsed.flags.has("--help") || parsed.flags.has("-h")) {
      printHelp();
      return 0;
    }
    await dispatchCommand(command, parsed);
    return typeof process.exitCode === "number" ? process.exitCode : 0;
  } catch (error) {
    process.stderr.write(`Error: ${formatSafeError(error)}\n`);
    if (error instanceof CliUsageError || error instanceof DisallowedTokenArgError) {
      return 2;
    }
    return 1;
  }
}

function resolveCanonicalPath(p: string): string {
  try {
    return realpathSync(p);
  } catch (error) {
    void error;
    return path.resolve(p);
  }
}

function isDirectExecution(): boolean {
  if (import.meta.url.startsWith("file:///$bunfs/")) {
    return true;
  }
  const argv1 = process.argv[1];
  if (argv1 === undefined) return false;
  try {
    return resolveCanonicalPath(argv1) === resolveCanonicalPath(fileURLToPath(import.meta.url));
  } catch (error) {
    void error;
    return false;
  }
}

if (isDirectExecution()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  });
}
