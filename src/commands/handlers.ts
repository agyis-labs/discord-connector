// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { existsSync, lstatSync, readFileSync } from "node:fs";

import {
  clearTokenFromKeyring,
  probeTokenSources,
  removeTokenFile,
  resolveBotToken,
  saveTokenToFile,
  storeTokenInKeyring,
} from "../auth/secret-store.ts";
import { resolveConnectorPaths } from "../config/paths.ts";
import {
  DEFAULT_POLICY,
  evaluateChannelAccess,
  listApprovedChannels,
  listApprovedDmUsers,
  loadConnectorPolicy,
  saveConnectorPolicy,
  type ChannelAccessMode,
  type ConnectorPolicy,
} from "../config/policy.ts";
import { pruneStagingDirectory, stageAttachment } from "../discord/attachments.ts";
import { DiscordRestClient } from "../discord/client.ts";
import { listDmInboxEntries, loadDmInbox } from "../discord/dm-inbox.ts";
import {
  buildBotInviteUrl,
  isPermissionProfileName,
  PERMISSION_PROFILES,
  type PermissionProfileName,
} from "../discord/permissions.ts";
import {
  getMessage,
  listAllowlistedChannels,
  listChannelThreads,
  listGuilds,
  readChannelMessages,
} from "../discord/reader.ts";
import { assertSnowflake } from "../discord/validation.ts";
import { OutboundWriteGuard } from "../discord/write-guards.ts";
import { runStdioMcpServer } from "../mcp/server.ts";
import { formatSafeError, redactDeep, wrapUntrustedDiscordContent } from "../security/redaction.ts";
import { appendAuditRecord } from "../telemetry/audit.ts";
import {
  CliUsageError,
  getBoolFlag,
  getIntFlag,
  getRequiredStringFlag,
  getStringFlag,
  type ParsedArgs,
} from "./args.ts";
import { dispatchDmCommand, handlePolicyDmSubcommand } from "./dm-handlers.ts";
import { dispatchWriteCommand } from "./write-handlers.ts";

export const PACKAGE_NAME = "@agyis-labs/discord-connector";
export const PACKAGE_VERSION = "0.1.0";

export interface ConnectorManifest {
  readonly package: string;
  readonly version: string;
  readonly cli: "agyis-dc";
  readonly transport: "discord-rest-v10";
  readonly defaultReadOnlyBitmask: string;
  readonly defaultReadOnlyBitmaskHex: string;
  readonly writeDefault: "disabled";
  readonly surfaces: readonly string[];
  readonly commands: readonly string[];
}

export function buildConnectorManifest(): ConnectorManifest {
  return {
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    cli: "agyis-dc",
    transport: "discord-rest-v10",
    defaultReadOnlyBitmask: PERMISSION_PROFILES.read.bitmaskDecimal,
    defaultReadOnlyBitmaskHex: PERMISSION_PROFILES.read.bitmaskHex,
    writeDefault: "disabled",
    surfaces: ["cli", "stdio-mcp", "antigravity-plugin", "audit-v2-jsonl"],
    commands: [
      "status",
      "invite",
      "auth",
      "policy",
      "guilds",
      "channels",
      "threads",
      "messages",
      "message",
      "dm",
      "attachments",
      "post",
      "edit",
      "react",
      "forum-post",
      "create-thread",
      "mcp",
      "doctor",
    ],
  };
}

function writeOut(data: unknown, asJson: boolean): void {
  const safe = redactDeep(data);
  if (asJson) {
    process.stdout.write(`${JSON.stringify(safe, null, 2)}\n`);
    return;
  }
  if (typeof safe === "string") {
    process.stdout.write(`${safe}\n`);
    return;
  }
  process.stdout.write(`${JSON.stringify(safe, null, 2)}\n`);
}

function runtimeWriteEnabled(parsed: ParsedArgs): boolean {
  return (
    getBoolFlag(parsed, "--enable-write") ||
    process.env["DISCORD_CONNECTOR_ALLOW_WRITE"] === "1"
  );
}

function createClientFromStore(): DiscordRestClient {
  const { token } = resolveBotToken();
  return new DiscordRestClient({ token });
}

function readStdinSync(): string {
  return readFileSync(0, "utf8");
}

function parseAccessMode(raw: string): ChannelAccessMode {
  if (
    raw === "read" ||
    raw === "read_attachments" ||
    raw === "write_reply" ||
    raw === "write_thread"
  ) {
    return raw;
  }
  throw new CliUsageError(
    `Invalid --mode "${raw}": expected read | read_attachments | write_reply | write_thread.`,
  );
}

export async function dispatchCommand(command: string, parsed: ParsedArgs): Promise<void> {
  const asJson = getBoolFlag(parsed, "--json");
  const paths = resolveConnectorPaths();
  const policyPath = getStringFlag(parsed, "--policy") ?? paths.policyPath;
  const stagingDir = getStringFlag(parsed, "--staging-dir") ?? paths.stagingDir;
  const writeAuditLogPath = getStringFlag(parsed, "--write-audit") ?? paths.writeAuditLogPath;
  const dmInboxPath = getStringFlag(parsed, "--inbox") ?? paths.dmInboxPath;

  switch (command) {
    case "status": {
      if (getBoolFlag(parsed, "--manifest")) {
        writeOut(buildConnectorManifest(), true);
        return;
      }
      const tokenProbe = probeTokenSources();
      const loaded = loadConnectorPolicy(policyPath);
      const inboxLoaded = loadDmInbox(dmInboxPath);
      const pendingDmRequests = listDmInboxEntries(inboxLoaded.state, { status: "pending" }).length;
      const unreadDmUsers = listDmInboxEntries(inboxLoaded.state, {
        status: "approved",
        unreadOnly: true,
      }).length;
      let botUser = undefined;
      if (getBoolFlag(parsed, "--verify-auth") && tokenProbe.configured) {
        const client = createClientFromStore();
        botUser = await client.verifyBotIdentity();
      }
      writeOut(
        {
          manifest: buildConnectorManifest(),
          auth: tokenProbe,
          policy: {
            exists: loaded.exists,
            defaultAction: loaded.policy.defaultAction,
            allowWrite: loaded.policy.allowWrite,
            guildCount: Object.keys(loaded.policy.guilds).length,
            dmsEnabled: loaded.policy.dms.enabled,
            dmOptInMode: loaded.policy.dms.optInMode,
            approvedDmUserCount: listApprovedDmUsers(loaded.policy.dms).length,
            pendingDmRequestCount: pendingDmRequests,
            unreadDmUserCount: unreadDmUsers,
          },
          runtimeWriteEnabled: runtimeWriteEnabled(parsed),
          ...(botUser !== undefined ? { botUser } : {}),
        },
        asJson,
      );
      return;
    }

    case "invite": {
      const clientId = getRequiredStringFlag(parsed, "--client-id");
      const rawProfile = getStringFlag(parsed, "--profile") ?? "read";
      if (!isPermissionProfileName(rawProfile)) {
        throw new CliUsageError(
          `Unknown profile "${rawProfile}". Expected: read | read-private-archives | reply | forum-write.`,
        );
      }
      const profile: PermissionProfileName = rawProfile;
      const guildId = getStringFlag(parsed, "--guild");
      const invite = buildBotInviteUrl(clientId, profile, guildId);
      writeOut(invite, asJson);
      return;
    }

    case "auth": {
      const sub = parsed.positionals[1];
      if (sub === "set") {
        const backend = getStringFlag(parsed, "--backend") ?? "auto";
        if (backend !== "auto" && backend !== "keyring" && backend !== "file") {
          throw new CliUsageError(`Invalid --backend "${backend}": expected auto | keyring | file.`);
        }
        const tokenFromStdin = readStdinSync().trim();
        if (tokenFromStdin.length === 0) {
          throw new CliUsageError(
            "Provide the bot token on stdin (e.g. printf '%s' \"$TOKEN\" | agyis-dc auth set). Passing --token on argv is blocked.",
          );
        }
        if (backend === "auto" || backend === "keyring") {
          const ok = storeTokenInKeyring(tokenFromStdin);
          if (ok) {
            writeOut({ stored: true, backend: "keyring" }, asJson);
            return;
          }
          if (backend === "keyring") {
            throw new Error("Failed to store token in OS keyring (secret-tool / security unavailable).");
          }
        }
        saveTokenToFile(tokenFromStdin, paths.tokenFilePath);
        writeOut({ stored: true, backend: "file", mode: "0600" }, asJson);
        return;
      }
      if (sub === "clear") {
        const clearedKeyring = clearTokenFromKeyring();
        const clearedFile = removeTokenFile(paths.tokenFilePath);
        writeOut({ clearedKeyring, clearedFile }, asJson);
        return;
      }
      if (sub === "check") {
        const { source, token } = resolveBotToken();
        const client = new DiscordRestClient({ token });
        const botUser = await client.verifyBotIdentity(true);
        writeOut({ ok: true, source, botUser }, asJson);
        return;
      }
      throw new CliUsageError("Usage: agyis-dc auth <set|check|clear> [--backend auto|keyring|file] [--json]");
    }

    case "policy": {
      const sub = parsed.positionals[1] ?? "show";
      if (sub === "init") {
        if (existsSync(policyPath) && !getBoolFlag(parsed, "--force")) {
          throw new CliUsageError("policy.json already exists. Pass --force to overwrite with defaults.");
        }
        saveConnectorPolicy(policyPath, DEFAULT_POLICY);
        writeOut({ initialized: true, mode: "0600", policy: DEFAULT_POLICY }, asJson);
        return;
      }
      if (sub === "show") {
        const loaded = loadConnectorPolicy(policyPath);
        writeOut({ exists: loaded.exists, policy: loaded.policy }, asJson);
        return;
      }
      if (sub === "allow-channel") {
        const guildId = assertSnowflake(getRequiredStringFlag(parsed, "--guild"), "guild_id");
        const channelId = assertSnowflake(getRequiredStringFlag(parsed, "--channel"), "channel_id");
        const mode = parseAccessMode(getStringFlag(parsed, "--mode") ?? "read");
        const label = getStringFlag(parsed, "--label");
        const note = getStringFlag(parsed, "--note");
        const loaded = loadConnectorPolicy(policyPath);
        const existingGuild = loaded.policy.guilds[guildId];
        const existingChannel = existingGuild?.channels[channelId];
        const effectiveNote = note !== undefined ? note : existingChannel?.note;
        const effectiveIncludeChildThreads = existingChannel?.includeChildThreads ?? true;
        const nextPolicy: ConnectorPolicy = {
          ...loaded.policy,
          guilds: {
            ...loaded.policy.guilds,
            [guildId]: {
              ...(label !== undefined
                ? { label }
                : existingGuild?.label !== undefined
                  ? { label: existingGuild.label }
                  : {}),
              channels: {
                ...(existingGuild?.channels ?? {}),
                [channelId]: {
                  mode,
                  includeChildThreads: effectiveIncludeChildThreads,
                  ...(effectiveNote !== undefined ? { note: effectiveNote } : {}),
                },
              },
              denyChannels: (existingGuild?.denyChannels ?? []).filter((id) => id !== channelId),
            },
          },
        };
        saveConnectorPolicy(policyPath, nextPolicy);
        writeOut(
          {
            updated: true,
            guildId,
            channelId,
            mode,
            ...(effectiveNote !== undefined ? { note: effectiveNote } : {}),
          },
          asJson,
        );
        return;
      }
      if (sub === "set-write") {
        const enable = getBoolFlag(parsed, "--enable");
        const disable = getBoolFlag(parsed, "--disable");
        if (enable === disable) {
          throw new CliUsageError("Usage: agyis-dc policy set-write <--enable|--disable> [--json]");
        }
        const loaded = loadConnectorPolicy(policyPath);
        const nextPolicy: ConnectorPolicy = {
          ...loaded.policy,
          allowWrite: enable,
        };
        saveConnectorPolicy(policyPath, nextPolicy);
        writeOut({ updated: true, allowWrite: enable }, asJson);
        return;
      }
      if (sub === "list-approved") {
        const writeOnly = getBoolFlag(parsed, "--write-only");
        const loaded = loadConnectorPolicy(policyPath);
        const approved = listApprovedChannels(loaded.policy, writeOnly);
        writeOut(
          {
            exists: loaded.exists,
            allowWrite: loaded.policy.allowWrite,
            writeOnly,
            approvedCount: approved.length,
            channels: approved,
          },
          asJson,
        );
        return;
      }
      if (sub === "check") {
        const channelId = assertSnowflake(getRequiredStringFlag(parsed, "--channel"), "channel_id");
        const guildId = getStringFlag(parsed, "--guild");
        if (guildId !== undefined) assertSnowflake(guildId, "guild_id");
        const parentChannelId = getStringFlag(parsed, "--parent");
        if (parentChannelId !== undefined) assertSnowflake(parentChannelId, "parent_channel_id");
        const mode = parseAccessMode(getStringFlag(parsed, "--mode") ?? "read");
        const loaded = loadConnectorPolicy(policyPath);
        const decision = evaluateChannelAccess(loaded.policy, {
          guildId,
          channelId,
          parentChannelId,
          requiredMode: mode,
          runtimeWriteEnabled: runtimeWriteEnabled(parsed),
        });
        writeOut(decision, asJson);
        if (!decision.allowed) {
          process.exitCode = 1;
        }
        return;
      }
      if (sub === "deny-channel") {
        const guildId = assertSnowflake(getRequiredStringFlag(parsed, "--guild"), "guild_id");
        const channelId = assertSnowflake(getRequiredStringFlag(parsed, "--channel"), "channel_id");
        const loaded = loadConnectorPolicy(policyPath);
        const existingGuild = loaded.policy.guilds[guildId];
        const denySet = new Set(existingGuild?.denyChannels ?? []);
        denySet.add(channelId);
        const nextChannels = { ...(existingGuild?.channels ?? {}) };
        delete nextChannels[channelId];
        const nextPolicy: ConnectorPolicy = {
          ...loaded.policy,
          guilds: {
            ...loaded.policy.guilds,
            [guildId]: {
              ...(existingGuild?.label !== undefined ? { label: existingGuild.label } : {}),
              channels: nextChannels,
              denyChannels: [...denySet],
            },
          },
        };
        saveConnectorPolicy(policyPath, nextPolicy);
        writeOut({ updated: true, guildId, channelId, denied: true }, asJson);
        return;
      }
      if (
        handlePolicyDmSubcommand({
          sub,
          parsed,
          policyPath,
          runtimeWriteEnabled: runtimeWriteEnabled(parsed),
          writeOut,
          asJson,
        })
      ) {
        return;
      }
      throw new CliUsageError(
        "Usage: agyis-dc policy <init|show|allow-channel|deny-channel|set-write|list-approved|check|set-dm|allow-dm|deny-dm|list-dms|check-dm> [options]",
      );
    }

    case "guilds": {
      const { policy } = loadConnectorPolicy(policyPath);
      const client = createClientFromStore();
      const guilds = await listGuilds(client, policy);
      writeOut(wrapUntrustedDiscordContent({ guilds }), asJson);
      return;
    }

    case "channels": {
      const guildId = getRequiredStringFlag(parsed, "--guild");
      const { policy } = loadConnectorPolicy(policyPath);
      const client = createClientFromStore();
      const res = await listAllowlistedChannels(client, policy, guildId);
      writeOut(wrapUntrustedDiscordContent(res), asJson);
      return;
    }

    case "threads": {
      const channelId = getRequiredStringFlag(parsed, "--channel");
      const { policy } = loadConnectorPolicy(policyPath);
      const client = createClientFromStore();
      const res = await listChannelThreads(client, policy, channelId, {
        includeActive: !getBoolFlag(parsed, "--no-active"),
        includePublicArchived: !getBoolFlag(parsed, "--no-public-archived"),
        includeJoinedPrivateArchived: !getBoolFlag(parsed, "--no-private-archived"),
        includeAllPrivateArchived: getBoolFlag(parsed, "--include-all-private-archived"),
        maxPages: getIntFlag(parsed, "--max-pages"),
      });
      writeOut(wrapUntrustedDiscordContent(res, res.warnings), asJson);
      return;
    }

    case "messages": {
      const channelId = getRequiredStringFlag(parsed, "--channel");
      const { policy } = loadConnectorPolicy(policyPath);
      const client = createClientFromStore();
      const res = await readChannelMessages(client, policy, channelId, {
        limit: getIntFlag(parsed, "--limit"),
        before: getStringFlag(parsed, "--before"),
        after: getStringFlag(parsed, "--after"),
        around: getStringFlag(parsed, "--around"),
        maxPages: getIntFlag(parsed, "--max-pages"),
        hydrateReplies: getBoolFlag(parsed, "--hydrate-replies"),
        replyDepth: getIntFlag(parsed, "--reply-depth"),
      });
      const auditOut = getStringFlag(parsed, "--output");
      if (auditOut !== undefined) {
        appendAuditRecord(auditOut, {
          action: "read_messages",
          guildId: res.channel.guildId,
          channelId: res.channel.id,
          outcome: "ok",
          itemCount: res.messages.length,
        });
      }
      writeOut(wrapUntrustedDiscordContent(res, res.warnings), asJson);
      return;
    }

    case "message": {
      const channelId = getRequiredStringFlag(parsed, "--channel");
      const messageId = getRequiredStringFlag(parsed, "--message");
      const { policy } = loadConnectorPolicy(policyPath);
      const client = createClientFromStore();
      const res = await getMessage(client, policy, channelId, messageId, false);
      writeOut(wrapUntrustedDiscordContent(res), asJson);
      return;
    }

    case "dm": {
      const { policy } = loadConnectorPolicy(policyPath);
      const res = await dispatchDmCommand({
        parsed,
        policy,
        policyPath,
        dmInboxPath,
        createClient: createClientFromStore,
        resolveToken: resolveBotToken,
        runtimeWriteEnabled: runtimeWriteEnabled(parsed),
        writeAuditLogPath,
      });
      writeOut(res, asJson);
      return;
    }

    case "attachments": {
      const sub = parsed.positionals[1];
      const { policy } = loadConnectorPolicy(policyPath);
      if (sub === "prune") {
        const result = pruneStagingDirectory(stagingDir, policy.limits);
        writeOut(result, asJson);
        return;
      }
      if (sub === "stage") {
        const channelId = getRequiredStringFlag(parsed, "--channel");
        const messageId = getRequiredStringFlag(parsed, "--message");
        const attachmentId = getRequiredStringFlag(parsed, "--attachment");
        const copyToBrowserRefArtifactDir = getStringFlag(parsed, "--copy-to-browser-ref");
        const client = createClientFromStore();
        const receipt = await stageAttachment(client, policy, {
          channelId,
          messageId,
          attachmentId,
          stagingDir,
          copyToBrowserRefArtifactDir,
        });
        writeOut(receipt, asJson);
        return;
      }
      throw new CliUsageError("Usage: agyis-dc attachments <stage|prune> [options]");
    }

    case "post":
    case "edit":
    case "react":
    case "forum-post":
    case "create-thread": {
      const { policy } = loadConnectorPolicy(policyPath);
      const client = createClientFromStore();
      const res = await dispatchWriteCommand({
        command,
        parsed,
        policy,
        client,
        runtimeWriteEnabled: runtimeWriteEnabled(parsed),
        writeAuditLogPath,
      });
      writeOut(res, asJson);
      return;
    }

    case "mcp": {
      const tokenProbe = probeTokenSources();
      const browserRefRoot = process.env["DISCORD_BROWSER_REF_ROOT"]?.trim();
      const uploadRoot = process.env["DISCORD_UPLOAD_ROOT"]?.trim();
      const writeGuard = new OutboundWriteGuard();
      let cachedClient: DiscordRestClient | undefined;
      await runStdioMcpServer({
        getPolicy: () => loadConnectorPolicy(policyPath),
        stagingDir,
        dmInboxPath,
        writeAuditLogPath,
        writeGuard,
        ...(browserRefRoot && browserRefRoot.length > 0
          ? { allowedBrowserRefRootDir: browserRefRoot }
          : {}),
        ...(uploadRoot && uploadRoot.length > 0 ? { allowedUploadRootDir: uploadRoot } : {}),
        runtimeWriteEnabled: runtimeWriteEnabled(parsed),
        tokenSource: tokenProbe.activeSource,
        getClient: () => {
          if (cachedClient === undefined) {
            cachedClient = createClientFromStore();
          }
          return cachedClient;
        },
      });
      return;
    }

    case "doctor": {
      const tokenProbe = probeTokenSources();
      const checks: { readonly name: string; readonly ok: boolean; readonly detail: string }[] = [];

      checks.push({
        name: "token_configured",
        ok: tokenProbe.configured,
        detail: tokenProbe.configured
          ? `Active source: ${tokenProbe.activeSource}`
          : tokenProbe.error !== undefined
            ? `Token error: ${formatSafeError(tokenProbe.error)}`
            : "No token configured (run 'agyis-dc auth set').",
      });

      if (existsSync(paths.tokenFilePath) && process.platform !== "win32") {
        const mode = lstatSync(paths.tokenFilePath).mode & 0o777;
        checks.push({
          name: "token_file_permissions",
          ok: (mode & 0o077) === 0,
          detail: `mode=${mode.toString(8)}`,
        });
      }

      let policyOk = true;
      let policyDetail = "Not created yet (defaultAction=deny).";
      try {
        const loaded = loadConnectorPolicy(policyPath);
        if (loaded.exists) {
          policyDetail = `Loaded (${Object.keys(loaded.policy.guilds).length} guild(s), dmsEnabled=${String(loaded.policy.dms.enabled)}, dmUsers=${listApprovedDmUsers(loaded.policy.dms).length}, allowWrite=${String(loaded.policy.allowWrite)})`;
        }
      } catch (error) {
        policyOk = false;
        policyDetail = formatSafeError(error);
      }
      checks.push({ name: "policy_rbac", ok: policyOk, detail: policyDetail });

      if (getBoolFlag(parsed, "--verify-auth") && tokenProbe.configured) {
        try {
          const client = createClientFromStore();
          const bot = await client.verifyBotIdentity(true);
          const guilds = await listGuilds(client, loadConnectorPolicy(policyPath).policy);
          const adminGuilds = guilds.filter((g) => g.hasAdministratorPermission);
          checks.push({
            name: "bot_identity",
            ok: bot.bot,
            detail: `Verified bot user ${bot.username} (${bot.id})`,
          });
          checks.push({
            name: "least_privilege_no_admin",
            ok: adminGuilds.length === 0,
            detail:
              adminGuilds.length === 0
                ? "No ADMINISTRATOR role detected."
                : `Warning: ADMINISTRATOR permission detected in ${adminGuilds.length} guild(s).`,
          });
        } catch (error) {
          checks.push({ name: "bot_identity", ok: false, detail: formatSafeError(error) });
        }
      }

      const ok = checks.every((c) => c.ok);
      writeOut({ ok, checks }, asJson);
      if (!ok) {
        process.exitCode = 1;
      }
      return;
    }

    default:
      throw new CliUsageError(`Unknown command "${command}". Run 'agyis-dc --help' for usage.`);
  }
}
