// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { homedir } from "node:os";
import path from "node:path";

export const APP_DIR_NAME = "agyis-discord";

export interface ConnectorPaths {
  readonly configDir: string;
  readonly dataDir: string;
  readonly cacheDir: string;
  readonly policyPath: string;
  readonly tokenFilePath: string;
  readonly stagingDir: string;
  readonly writeAuditLogPath: string;
  readonly dmInboxPath: string;
}

export interface PathResolveOptions {
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
  readonly platform?: NodeJS.Platform | undefined;
  readonly homeDir?: string | undefined;
}

function nonEmpty(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function resolveConnectorPaths(options?: PathResolveOptions): ConnectorPaths {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const home = nonEmpty(options?.homeDir) ?? homedir();

  const xdgConfig = nonEmpty(env["XDG_CONFIG_HOME"]);
  const xdgData = nonEmpty(env["XDG_DATA_HOME"]);
  const xdgCache = nonEmpty(env["XDG_CACHE_HOME"]);
  const appData = nonEmpty(env["APPDATA"]);
  const localAppData = nonEmpty(env["LOCALAPPDATA"]);

  let defaultConfigDir: string;
  let defaultDataDir: string;
  let defaultCacheDir: string;

  if (platform === "win32") {
    const baseAppData = appData ?? path.join(home, "AppData", "Roaming");
    const baseLocal = localAppData ?? path.join(home, "AppData", "Local");
    defaultConfigDir = path.join(baseAppData, APP_DIR_NAME);
    defaultDataDir = path.join(baseLocal, APP_DIR_NAME, "data");
    defaultCacheDir = path.join(baseLocal, APP_DIR_NAME, "cache");
  } else if (platform === "darwin") {
    defaultConfigDir = xdgConfig
      ? path.join(xdgConfig, APP_DIR_NAME)
      : path.join(home, "Library", "Application Support", APP_DIR_NAME);
    defaultDataDir = xdgData
      ? path.join(xdgData, APP_DIR_NAME)
      : path.join(home, "Library", "Application Support", APP_DIR_NAME, "data");
    defaultCacheDir = xdgCache
      ? path.join(xdgCache, APP_DIR_NAME)
      : path.join(home, "Library", "Caches", APP_DIR_NAME);
  } else {
    defaultConfigDir = path.join(xdgConfig ?? path.join(home, ".config"), APP_DIR_NAME);
    defaultDataDir = path.join(xdgData ?? path.join(home, ".local", "share"), APP_DIR_NAME);
    defaultCacheDir = path.join(xdgCache ?? path.join(home, ".cache"), APP_DIR_NAME);
  }

  const configDir = nonEmpty(env["DISCORD_CONFIG_DIR"]) ?? defaultConfigDir;
  const dataDir = nonEmpty(env["DISCORD_DATA_DIR"]) ?? defaultDataDir;
  const cacheDir = nonEmpty(env["DISCORD_CACHE_DIR"]) ?? defaultCacheDir;
  const policyPath = nonEmpty(env["DISCORD_POLICY_PATH"]) ?? path.join(configDir, "policy.json");
  const tokenFilePath = nonEmpty(env["DISCORD_TOKEN_FILE"]) ?? path.join(configDir, "token");
  const stagingDir = nonEmpty(env["DISCORD_STAGING_DIR"]) ?? path.join(dataDir, "staging");
  const writeAuditLogPath =
    nonEmpty(env["DISCORD_WRITE_AUDIT_PATH"]) ?? path.join(dataDir, "write-audit.jsonl");
  const dmInboxPath =
    nonEmpty(env["DISCORD_DM_INBOX_PATH"]) ?? path.join(dataDir, "dm-inbox.json");

  return {
    configDir,
    dataDir,
    cacheDir,
    policyPath,
    tokenFilePath,
    stagingDir,
    writeAuditLogPath,
    dmInboxPath,
  };
}
