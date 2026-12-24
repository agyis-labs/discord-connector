// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { assertNoTokenInArgv } from "../security/redaction.ts";

export interface ParsedArgs {
  readonly positionals: readonly string[];
  readonly flags: ReadonlyMap<string, string | boolean>;
  readonly multiFlags: ReadonlyMap<string, readonly string[]>;
}

export class CliUsageError extends Error {
  readonly exitCode = 2;
  constructor(message: string) {
    super(message);
    this.name = "CliUsageError";
  }
}

const VALUE_FLAGS: ReadonlySet<string> = new Set([
  "--client-id",
  "--profile",
  "--guild",
  "--channel",
  "--parent",
  "--message",
  "--attachment",
  "--mode",
  "--label",
  "--limit",
  "--before",
  "--after",
  "--around",
  "--max-pages",
  "--reply-depth",
  "--reply-to",
  "--content",
  "--title",
  "--tag",
  "--emoji",
  "--policy",
  "--staging-dir",
  "--copy-to-browser-ref",
  "--backend",
  "--output",
  "--note",
  "--embed-title",
  "--embed-description",
  "--embed-url",
  "--embed-color",
  "--embed-footer",
  "--embed-field",
  "--attach",
  "--idempotency-key",
  "--name",
  "--from-message",
  "--auto-archive",
  "--write-audit",
  "--user",
  "--opt-in-mode",
  "--default-mode",
  "--contains",
  "--since",
  "--max-users",
  "--max-results",
  "--inbox",
  "--status",
]);

const BOOL_FLAGS: ReadonlySet<string> = new Set([
  "--help",
  "-h",
  "--version",
  "-v",
  "--json",
  "--manifest",
  "--verify-auth",
  "--force",
  "--no-active",
  "--no-public-archived",
  "--no-private-archived",
  "--include-all-private-archived",
  "--hydrate-replies",
  "--enable-write",
  "--send",
  "--enable",
  "--disable",
  "--write-only",
  "--split",
  "--allow-duplicate",
  "--resolve",
  "--include-latest",
  "--from-user-only",
  "--unread-only",
  "--deny",
  "--no-auto-ack",
  "--set-invite-code-stdin",
  "--clear-invite-code",
]);

export function parseCliArgs(argv: readonly string[]): ParsedArgs {
  assertNoTokenInArgv(argv);

  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();
  const multiFlags = new Map<string, string[]>();

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? "";
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (!arg.startsWith("-") || arg === "-") {
      positionals.push(arg);
      continue;
    }
    const eqIdx = arg.indexOf("=");
    if (eqIdx > 0) {
      const key = arg.slice(0, eqIdx);
      const val = arg.slice(eqIdx + 1);
      if (!VALUE_FLAGS.has(key) && !BOOL_FLAGS.has(key)) {
        throw new CliUsageError(`Unknown flag: ${key}`);
      }
      flags.set(key, val);
      const list = multiFlags.get(key) ?? [];
      list.push(val);
      multiFlags.set(key, list);
      continue;
    }
    if (VALUE_FLAGS.has(arg)) {
      const next = argv[i + 1];
      if (next === undefined) {
        throw new CliUsageError(`Flag ${arg} requires a value.`);
      }
      flags.set(arg, next);
      const list = multiFlags.get(arg) ?? [];
      list.push(next);
      multiFlags.set(arg, list);
      i += 1;
      continue;
    }
    if (!BOOL_FLAGS.has(arg)) {
      throw new CliUsageError(`Unknown flag: ${arg}`);
    }
    flags.set(arg, true);
  }

  return { positionals, flags, multiFlags };
}

export function getStringFlag(parsed: ParsedArgs, flag: string): string | undefined {
  const val = parsed.flags.get(flag);
  if (val === undefined) return undefined;
  if (typeof val !== "string") {
    throw new CliUsageError(`Flag ${flag} expects a string value.`);
  }
  return val;
}

export function getRequiredStringFlag(parsed: ParsedArgs, flag: string): string {
  const val = getStringFlag(parsed, flag);
  if (val === undefined || val.trim().length === 0) {
    throw new CliUsageError(`Missing required flag ${flag}.`);
  }
  return val.trim();
}

export function getBoolFlag(parsed: ParsedArgs, flag: string): boolean {
  const val = parsed.flags.get(flag);
  if (val === undefined) return false;
  if (typeof val === "boolean") return val;
  if (val === "true" || val === "1") return true;
  if (val === "false" || val === "0") return false;
  throw new CliUsageError(`Flag ${flag} expects a boolean value.`);
}

export function getIntFlag(parsed: ParsedArgs, flag: string): number | undefined {
  const raw = getStringFlag(parsed, flag);
  if (raw === undefined) return undefined;
  if (!/^\d+$/.test(raw)) {
    throw new CliUsageError(`Flag ${flag} expects a positive integer.`);
  }
  const num = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(num) || num < 1) {
    throw new CliUsageError(`Flag ${flag} expects a positive integer.`);
  }
  return num;
}
