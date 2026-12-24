// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import { resolveConnectorPaths } from "../config/paths.ts";

export type TokenSource = "keyring" | "file" | "env";

export interface ResolvedToken {
  readonly token: string;
  readonly source: TokenSource;
}

export interface KeyringRunnerResult {
  readonly ok: boolean;
  readonly stdout: string;
  readonly stderr: string;
}

export type KeyringCommandRunner = (
  command: string,
  args: readonly string[],
  stdin?: string,
) => KeyringRunnerResult;

export interface SecretStoreOptions {
  readonly tokenFilePath?: string | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
  readonly platform?: NodeJS.Platform | undefined;
  readonly disableKeyring?: boolean | undefined;
  readonly commandRunner?: KeyringCommandRunner | undefined;
}

export class SecretStoreError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "SecretStoreError";
    this.code = code;
  }
}

const KEYRING_SERVICE = "agyis-discord";
const KEYRING_ACCOUNT = "bot_token";
const KEYRING_LABEL = "Agyis Discord Connector Bot Token";

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === "ENOENT"
  );
}

function defaultCommandRunner(
  command: string,
  args: readonly string[],
  stdin?: string,
): KeyringRunnerResult {
  try {
    const out = execFileSync(command, [...args], {
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      ...(stdin !== undefined ? { input: stdin } : {}),
      timeout: 5000,
    });
    return { ok: true, stdout: out, stderr: "" };
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    return { ok: false, stdout: "", stderr: msg };
  }
}

function normalizeToken(raw: string): string {
  const trimmed = raw.trim().replace(/^Bot\s+/i, "").trim();
  if (trimmed.length < 20 || /\s/.test(trimmed)) {
    throw new SecretStoreError(
      "INVALID_TOKEN_FORMAT",
      "Discord bot token appears malformed (expected a single non-whitespace token string).",
    );
  }
  return trimmed;
}

function lookupKeyringToken(
  platform: NodeJS.Platform,
  runner: KeyringCommandRunner,
): string | undefined {
  if (platform === "linux") {
    const res = runner("secret-tool", [
      "lookup",
      "service",
      KEYRING_SERVICE,
      "account",
      KEYRING_ACCOUNT,
    ]);
    if (res.ok && res.stdout.trim().length > 0) {
      return res.stdout.trim();
    }
    return undefined;
  }
  if (platform === "darwin") {
    const res = runner("security", [
      "find-generic-password",
      "-s",
      KEYRING_SERVICE,
      "-a",
      KEYRING_ACCOUNT,
      "-w",
    ]);
    if (res.ok && res.stdout.trim().length > 0) {
      return res.stdout.trim();
    }
    return undefined;
  }
  return undefined;
}

export function storeTokenInKeyring(
  rawToken: string,
  options?: SecretStoreOptions,
): boolean {
  const token = normalizeToken(rawToken);
  const platform = options?.platform ?? process.platform;
  const runner = options?.commandRunner ?? defaultCommandRunner;

  if (platform === "linux") {
    const res = runner(
      "secret-tool",
      [
        "store",
        `--label=${KEYRING_LABEL}`,
        "service",
        KEYRING_SERVICE,
        "account",
        KEYRING_ACCOUNT,
      ],
      token,
    );
    return res.ok;
  }
  if (platform === "darwin") {
    const escaped = token.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    const cmd = `add-generic-password -U -s "${KEYRING_SERVICE}" -a "${KEYRING_ACCOUNT}" -w "${escaped}"\n`;
    const res = runner("security", ["-i"], cmd);
    return res.ok && !/(?:security:|error|failed)/i.test(res.stderr);
  }
  return false;
}

export function clearTokenFromKeyring(options?: SecretStoreOptions): boolean {
  const platform = options?.platform ?? process.platform;
  const runner = options?.commandRunner ?? defaultCommandRunner;

  if (platform === "linux") {
    return runner("secret-tool", [
      "clear",
      "service",
      KEYRING_SERVICE,
      "account",
      KEYRING_ACCOUNT,
    ]).ok;
  }
  if (platform === "darwin") {
    return runner("security", [
      "delete-generic-password",
      "-s",
      KEYRING_SERVICE,
      "-a",
      KEYRING_ACCOUNT,
    ]).ok;
  }
  return false;
}

export function readTokenFromFile(
  tokenFilePath: string,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  let stat;
  try {
    stat = lstatSync(tokenFilePath);
  } catch (error) {
    if (isEnoent(error)) return undefined;
    throw error;
  }
  if (stat.isSymbolicLink()) {
    throw new SecretStoreError("TOKEN_FILE_SYMLINK", "Refusing to read Discord token from a symlink.");
  }
  if (!stat.isFile()) {
    throw new SecretStoreError("TOKEN_FILE_INVALID", "Discord token path must be a regular file.");
  }
  if (platform !== "win32") {
    const dirStat = lstatSync(path.dirname(tokenFilePath));
    if (dirStat.isSymbolicLink()) {
      throw new SecretStoreError("TOKEN_DIR_SYMLINK", "Refusing to read Discord token from a symlinked directory.");
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new SecretStoreError(
        "INSECURE_TOKEN_FILE",
        `Insecure permissions on Discord token file (mode ${(stat.mode & 0o777).toString(8)}). Fix with: chmod 600 <tokenFile>.`,
      );
    }
    if ((dirStat.mode & 0o077) !== 0) {
      throw new SecretStoreError(
        "INSECURE_TOKEN_DIR",
        `Insecure permissions on Discord token directory (mode ${(dirStat.mode & 0o777).toString(8)}). Fix with: chmod 700 <configDir>.`,
      );
    }
  }
  const content = readFileSync(tokenFilePath, "utf8").trim();
  if (content.length === 0) return undefined;
  return normalizeToken(content);
}

export function saveTokenToFile(
  rawToken: string,
  tokenFilePath: string,
  platform: NodeJS.Platform = process.platform,
): void {
  const token = normalizeToken(rawToken);
  const dir = path.dirname(tokenFilePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirStat = lstatSync(dir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new SecretStoreError("TOKEN_DIR_SYMLINK", "Refusing to store token in a symlinked directory.");
  }
  if (platform !== "win32") {
    chmodSync(dir, 0o700);
  }

  try {
    const existing = lstatSync(tokenFilePath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new SecretStoreError("TOKEN_FILE_SYMLINK", "Refusing to write Discord token to a symlink or non-regular file.");
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  const tmpPath = `${tokenFilePath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  writeFileSync(tmpPath, `${token}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" });
  if (platform !== "win32") {
    chmodSync(tmpPath, 0o600);
  }
  renameSync(tmpPath, tokenFilePath);
}

export function removeTokenFile(tokenFilePath: string): boolean {
  let stat;
  try {
    stat = lstatSync(tokenFilePath);
  } catch (error) {
    if (isEnoent(error)) return false;
    throw error;
  }
  if (stat.isSymbolicLink()) {
    throw new SecretStoreError("TOKEN_FILE_SYMLINK", "Refusing to unlink a symlinked token file.");
  }
  unlinkSync(tokenFilePath);
  return true;
}

export function resolveBotToken(options?: SecretStoreOptions): ResolvedToken {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const paths = resolveConnectorPaths({ env, platform });
  const tokenFilePath = options?.tokenFilePath ?? paths.tokenFilePath;
  const disableKeyring = options?.disableKeyring ?? env["DISCORD_DISABLE_KEYRING"] === "1";

  if (!disableKeyring) {
    const runner = options?.commandRunner ?? defaultCommandRunner;
    const keyringToken = lookupKeyringToken(platform, runner);
    if (keyringToken !== undefined) {
      return { token: normalizeToken(keyringToken), source: "keyring" };
    }
  }

  const fileToken = readTokenFromFile(tokenFilePath, platform);
  if (fileToken !== undefined) {
    return { token: fileToken, source: "file" };
  }

  const envToken = env["DISCORD_BOT_TOKEN"]?.trim();
  if (envToken !== undefined && envToken.length > 0) {
    return { token: normalizeToken(envToken), source: "env" };
  }

  throw new SecretStoreError(
    "TOKEN_NOT_FOUND",
    "No Discord bot token configured. Run 'agyis-dc auth set' (stores in OS keyring or chmod 600 file) or set DISCORD_BOT_TOKEN.",
  );
}

export function probeTokenSources(options?: SecretStoreOptions): {
  readonly configured: boolean;
  readonly activeSource: TokenSource | "none";
  readonly tokenFileExists: boolean;
  readonly envPresent: boolean;
  readonly error?: string | undefined;
} {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const paths = resolveConnectorPaths({ env, platform });
  const tokenFilePath = options?.tokenFilePath ?? paths.tokenFilePath;
  let tokenFileExists = false;
  try {
    lstatSync(tokenFilePath);
    tokenFileExists = true;
  } catch (error) {
    if (!isEnoent(error)) tokenFileExists = true;
  }
  const envPresent = (env["DISCORD_BOT_TOKEN"]?.trim().length ?? 0) > 0;
  try {
    const resolved = resolveBotToken(options);
    return {
      configured: true,
      activeSource: resolved.source,
      tokenFileExists,
      envPresent,
    };
  } catch (error) {
    const isNotFound = error instanceof SecretStoreError && error.code === "TOKEN_NOT_FOUND";
    return {
      configured: false,
      activeSource: "none",
      tokenFileExists,
      envPresent,
      ...(!isNotFound
        ? { error: error instanceof Error ? error.message : String(error) }
        : {}),
    };
  }
}
