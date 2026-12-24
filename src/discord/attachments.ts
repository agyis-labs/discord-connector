// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import { assertChannelAccess, type ConnectorPolicy, type PolicyLimits } from "../config/policy.ts";
import type { DiscordRestClient, FetchLike } from "./client.ts";
import { CONNECTOR_USER_AGENT } from "./client.ts";
import { getAuthorizedChannel } from "./reader.ts";
import type { DiscordAttachmentRaw } from "./types.ts";
import {
  assertSnowflake,
  extractDmRecipientUserId,
  parseAttachmentExpiry,
  parseDiscordMessage,
  parseRefreshedUrlsResponse,
} from "./validation.ts";

export const ALLOWED_CDN_HOSTS: ReadonlySet<string> = new Set([
  "cdn.discordapp.com",
  "media.discordapp.com",
]);

const EXECUTABLE_EXTENSIONS: ReadonlySet<string> = new Set([
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bat",
  ".cmd",
  ".ps1",
  ".sh",
  ".bash",
  ".zsh",
  ".msi",
  ".com",
  ".scr",
  ".vbs",
  ".jar",
  ".appimage",
  ".js",
  ".mjs",
  ".cjs",
  ".py",
  ".hta",
  ".lnk",
  ".wasm",
  ".svg",
  ".html",
  ".htm",
]);

const WINDOWS_RESERVED_NAMES: ReadonlySet<string> = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

export class AttachmentSecurityError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "AttachmentSecurityError";
    this.code = code;
  }
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === "ENOENT"
  );
}

export interface MagicByteInspection {
  readonly detectedType: string;
  readonly isExecutable: boolean;
}

export function inspectMagicBytes(bytes: Uint8Array): MagicByteInspection {
  // Handle optional UTF-8 BOM before shebang
  const bomOffset =
    bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
  if (bytes.length >= bomOffset + 2 && bytes[bomOffset] === 0x23 && bytes[bomOffset + 1] === 0x21) {
    return { detectedType: "text/x-shellscript", isExecutable: true };
  }

  if (bytes.length >= 4) {
    const b0 = bytes[0]!;
    const b1 = bytes[1]!;
    const b2 = bytes[2]!;
    const b3 = bytes[3]!;

    // ELF binary
    if (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) {
      return { detectedType: "application/x-elf", isExecutable: true };
    }
    // WebAssembly (\0asm)
    if (b0 === 0x00 && b1 === 0x61 && b2 === 0x73 && b3 === 0x6d) {
      return { detectedType: "application/wasm", isExecutable: true };
    }
    // Mach-O (32/64/universal big & little endian)
    const magic32 = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
    if (
      magic32 === 0xfeedface ||
      magic32 === 0xcefaedfe ||
      magic32 === 0xfeedfacf ||
      magic32 === 0xcffaedfe ||
      magic32 === 0xcafebabe
    ) {
      return { detectedType: "application/x-mach-binary", isExecutable: true };
    }
    // PNG
    if (b0 === 0x89 && b1 === 0x50 && b2 === 0x4e && b3 === 0x47) {
      return { detectedType: "image/png", isExecutable: false };
    }
    // PDF
    if (b0 === 0x25 && b1 === 0x50 && b2 === 0x44 && b3 === 0x46) {
      return { detectedType: "application/pdf", isExecutable: false };
    }
    // GIF
    if (b0 === 0x47 && b1 === 0x49 && b2 === 0x46 && b3 === 0x38) {
      return { detectedType: "image/gif", isExecutable: false };
    }
    // ZIP
    if (b0 === 0x50 && b1 === 0x4b && (b2 === 0x03 || b2 === 0x05 || b2 === 0x07)) {
      return { detectedType: "application/zip", isExecutable: false };
    }
    // RIFF/WEBP
    if (
      bytes.length >= 12 &&
      b0 === 0x52 && b1 === 0x49 && b2 === 0x46 && b3 === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
    ) {
      return { detectedType: "image/webp", isExecutable: false };
    }
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { detectedType: "image/jpeg", isExecutable: false };
  }
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { detectedType: "application/x-dosexec", isExecutable: true };
  }
  return { detectedType: "application/octet-stream", isExecutable: false };
}

export function sanitizeAttachmentFilename(rawName: string): string {
  const baseOnly = rawName.split(/[\\/]/).pop() ?? "attachment";
  const cleaned = baseOnly
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .replace(/[\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/\.\.+/g, ".")
    .replace(/[^A-Za-z0-9._-]/g, "_")
    .replace(/^\.+/, "")
    .replace(/[. ]+$/, "")
    .trim();

  let safe = cleaned.length > 0 ? cleaned : "attachment.bin";
  const firstDotIdx = safe.indexOf(".");
  const firstSegment = firstDotIdx > 0 ? safe.slice(0, firstDotIdx) : safe;
  if (WINDOWS_RESERVED_NAMES.has(firstSegment.toUpperCase())) {
    safe = `file_${safe}`;
  }

  if (safe.length > 120) {
    const lastDotIdx = safe.lastIndexOf(".");
    const stem = lastDotIdx > 0 ? safe.slice(0, lastDotIdx) : safe;
    const ext = lastDotIdx > 0 ? safe.slice(lastDotIdx).slice(0, 16) : "";
    safe = `${stem.slice(0, Math.max(1, 120 - ext.length))}${ext}`.replace(/[. ]+$/, "");
  }
  return safe.length > 0 ? safe : "attachment.bin";
}

export function assertAllowedCdnUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    void error;
    throw new AttachmentSecurityError("INVALID_CDN_URL", "Invalid Discord attachment URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new AttachmentSecurityError(
      "INSECURE_CDN_SCHEME",
      `Refusing non-HTTPS attachment URL scheme: ${parsed.protocol}`,
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new AttachmentSecurityError(
      "DISALLOWED_CDN_CREDENTIALS",
      "Refusing Discord attachment URL containing embedded userinfo credentials.",
    );
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new AttachmentSecurityError(
      "DISALLOWED_CDN_PORT",
      `Refusing non-443 port on Discord attachment URL: ${parsed.port}`,
    );
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_CDN_HOSTS.has(host)) {
    throw new AttachmentSecurityError(
      "DISALLOWED_CDN_HOST",
      `Refusing attachment download from non-Discord CDN host: ${host}`,
    );
  }
  return parsed;
}

function assertNonSymlinkDir(dirPath: string, code: string, label: string): void {
  let stat;
  try {
    stat = lstatSync(dirPath);
  } catch (error) {
    if (isEnoent(error)) return;
    throw error;
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new AttachmentSecurityError(code, `Refusing symlink or non-directory ${label}.`);
  }
}

export interface PruneResult {
  readonly removedFiles: number;
  readonly remainingFiles: number;
  readonly remainingBytes: number;
}

export function pruneStagingDirectory(
  stagingDir: string,
  limits: Pick<PolicyLimits, "maxStagingTotalBytes" | "stagingTtlHours">,
  nowMs: number = Date.now(),
): PruneResult {
  let dirStat;
  try {
    dirStat = lstatSync(stagingDir);
  } catch (error) {
    if (isEnoent(error)) {
      return { removedFiles: 0, remainingFiles: 0, remainingBytes: 0 };
    }
    throw error;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new AttachmentSecurityError("STAGING_DIR_SYMLINK", "Refusing symlinked staging directory.");
  }

  const ttlMs = limits.stagingTtlHours * 3600 * 1000;
  const entries = readdirSync(stagingDir, { withFileTypes: true });
  const files: { readonly abs: string; readonly size: number; readonly mtimeMs: number }[] = [];
  let removedFiles = 0;

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const abs = path.join(stagingDir, entry.name);
    let st;
    try {
      st = lstatSync(abs);
    } catch (error) {
      if (isEnoent(error)) continue;
      throw error;
    }
    if (st.isSymbolicLink()) continue;
    if (nowMs - st.mtimeMs > ttlMs) {
      try {
        unlinkSync(abs);
        removedFiles += 1;
      } catch (error) {
        if (!isEnoent(error)) throw error;
      }
      continue;
    }
    files.push({ abs, size: st.size, mtimeMs: st.mtimeMs });
  }

  files.sort((a, b) => a.mtimeMs - b.mtimeMs);
  let totalBytes = files.reduce((sum, f) => sum + f.size, 0);
  let idx = 0;
  while (totalBytes > limits.maxStagingTotalBytes && idx < files.length) {
    const victim = files[idx]!;
    try {
      unlinkSync(victim.abs);
    } catch (error) {
      if (!isEnoent(error)) throw error;
    }
    totalBytes -= victim.size;
    removedFiles += 1;
    idx += 1;
  }

  return {
    removedFiles,
    remainingFiles: files.length - idx,
    remainingBytes: totalBytes,
  };
}

export interface StageAttachmentOptions {
  readonly channelId: string;
  readonly messageId: string;
  readonly attachmentId: string;
  readonly stagingDir: string;
  readonly copyToBrowserRefArtifactDir?: string | undefined;
  readonly allowedBrowserRefRootDir?: string | undefined;
  readonly fetchImpl?: FetchLike | undefined;
  readonly now?: (() => number) | undefined;
}

export interface StagedAttachmentReceipt {
  readonly attachmentId: string;
  readonly channelId: string;
  readonly messageId: string;
  readonly originalFilename: string;
  readonly safeFilename: string;
  readonly stagedPath: string;
  readonly browserRefPath?: string | undefined;
  readonly sizeBytes: number;
  readonly sha256: string;
  readonly declaredContentType?: string | undefined;
  readonly detectedType: string;
  readonly warnings: readonly string[];
  readonly refreshedUrl: boolean;
}

async function downloadAllowlistedBytes(
  initialUrl: string,
  maxBytes: number,
  fetchImpl: FetchLike,
): Promise<Uint8Array> {
  let currentUrl = assertAllowedCdnUrl(initialUrl);
  const maxRedirects = 2;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const response = await fetchImpl(currentUrl, {
      method: "GET",
      headers: { "User-Agent": CONNECTOR_USER_AGENT },
      redirect: "manual",
      signal: AbortSignal.timeout(30_000),
    });

    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      const location = response.headers.get("location");
      if (location === null) {
        throw new AttachmentSecurityError("CDN_REDIRECT_INVALID", "Redirect response missing Location header.");
      }
      if (hop === maxRedirects) {
        throw new AttachmentSecurityError("CDN_REDIRECT_LIMIT", "Too many redirects downloading attachment.");
      }
      currentUrl = assertAllowedCdnUrl(new URL(location, currentUrl).toString());
      continue;
    }

    if (!response.ok) {
      await response.body?.cancel();
      throw new AttachmentSecurityError(
        "CDN_DOWNLOAD_FAILED",
        `Discord CDN returned HTTP ${response.status} while downloading attachment.`,
      );
    }

    const declaredLength = response.headers.get("content-length");
    if (declaredLength !== null) {
      const len = Number.parseInt(declaredLength, 10);
      if (Number.isFinite(len) && len > maxBytes) {
        await response.body?.cancel();
        throw new AttachmentSecurityError(
          "ATTACHMENT_TOO_LARGE",
          `Attachment Content-Length (${len} bytes) exceeds policy limit (${maxBytes} bytes).`,
        );
      }
    }

    if (response.body === null) {
      const buf = new Uint8Array(await response.arrayBuffer());
      if (buf.byteLength > maxBytes) {
        throw new AttachmentSecurityError(
          "ATTACHMENT_TOO_LARGE",
          `Attachment size (${buf.byteLength} bytes) exceeds policy limit (${maxBytes} bytes).`,
        );
      }
      return buf;
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value === undefined) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new AttachmentSecurityError(
            "ATTACHMENT_TOO_LARGE",
            `Attachment stream exceeded policy limit (${maxBytes} bytes).`,
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  throw new AttachmentSecurityError("CDN_DOWNLOAD_FAILED", "Attachment download did not complete.");
}

function copyStagedToBrowserRef(
  stagedPath: string,
  stagedFileName: string,
  artifactDir: string,
  allowedRootDir?: string,
): string {
  let artifactStat;
  try {
    artifactStat = lstatSync(artifactDir);
  } catch (error) {
    void error;
    throw new AttachmentSecurityError(
      "BROWSER_REF_DIR_MISSING",
      "copyToBrowserRefArtifactDir must point to an existing artifact directory.",
    );
  }
  if (artifactStat.isSymbolicLink() || !artifactStat.isDirectory()) {
    throw new AttachmentSecurityError(
      "BROWSER_REF_DIR_INVALID",
      "copyToBrowserRefArtifactDir must be a non-symlink directory.",
    );
  }

  const realArtifactDir = realpathSync(artifactDir);
  if (allowedRootDir !== undefined) {
    const realRoot = realpathSync(allowedRootDir);
    const rel = path.relative(realRoot, realArtifactDir);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new AttachmentSecurityError(
        "BROWSER_REF_OUTSIDE_ROOT",
        "copyToBrowserRefArtifactDir is outside the allowed artifact root.",
      );
    }
  }

  const sandboxDir = path.join(realArtifactDir, "browser_sandbox");
  const refsDir = path.join(sandboxDir, "references");
  assertNonSymlinkDir(sandboxDir, "BROWSER_REF_SYMLINK", "browser_sandbox");
  assertNonSymlinkDir(refsDir, "BROWSER_REF_SYMLINK", "browser_sandbox/references");

  mkdirSync(refsDir, { recursive: true, mode: 0o700 });
  assertNonSymlinkDir(sandboxDir, "BROWSER_REF_SYMLINK", "browser_sandbox");
  assertNonSymlinkDir(refsDir, "BROWSER_REF_SYMLINK", "browser_sandbox/references");

  const dest = path.join(refsDir, stagedFileName);
  try {
    const existing = lstatSync(dest);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new AttachmentSecurityError(
        "BROWSER_REF_SYMLINK",
        "Refusing to overwrite symlink or non-regular file in browser_sandbox/references.",
      );
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  const tmpDest = `${dest}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  writeFileSync(tmpDest, readFileSync(stagedPath), { mode: 0o600, flag: "wx" });
  if (process.platform !== "win32") {
    chmodSync(tmpDest, 0o600);
  }
  renameSync(tmpDest, dest);
  return dest;
}

export async function stageAttachment(
  client: DiscordRestClient,
  policy: ConnectorPolicy,
  options: StageAttachmentOptions,
): Promise<StagedAttachmentReceipt> {
  assertSnowflake(options.channelId, "channel_id");
  assertSnowflake(options.messageId, "message_id");
  assertSnowflake(options.attachmentId, "attachment_id");

  const channel = await getAuthorizedChannel(client, policy, options.channelId, "read_attachments");
  assertChannelAccess(policy, {
    guildId: channel.guildId,
    channelId: channel.id,
    channelType: channel.type,
    parentChannelId: channel.parentId,
    recipientUserId: extractDmRecipientUserId(channel),
    requiredMode: "read_attachments",
  });

  const rawMsg = await client.requestJson({
    method: "GET",
    path: `/channels/${channel.id}/messages/${options.messageId}`,
    routeTemplate: "/channels/{channel.id}/messages/{message.id}",
    majorParam: channel.id,
  });
  const parsedMsg = parseDiscordMessage(rawMsg, true);
  const target: DiscordAttachmentRaw | undefined = parsedMsg.rawAttachments?.find(
    (a) => a.id === options.attachmentId,
  );
  if (target === undefined) {
    throw new AttachmentSecurityError(
      "ATTACHMENT_NOT_FOUND",
      `Attachment ${options.attachmentId} not found on message ${options.messageId}.`,
    );
  }

  if (target.size > policy.limits.maxAttachmentBytes) {
    throw new AttachmentSecurityError(
      "ATTACHMENT_TOO_LARGE",
      `Attachment size (${target.size} bytes) exceeds policy limit (${policy.limits.maxAttachmentBytes} bytes).`,
    );
  }

  const nowMs = (options.now ?? (() => Date.now()))();
  let downloadUrl = target.url;
  let refreshedUrl = false;
  const expiryInfo = parseAttachmentExpiry(target.url);
  if (expiryInfo.expiresAt !== undefined) {
    const expMs = Date.parse(expiryInfo.expiresAt);
    if (Number.isFinite(expMs) && expMs - nowMs < 60_000) {
      const rawRefreshed = await client.requestJson({
        method: "POST",
        path: "/attachments/refresh-urls",
        routeTemplate: "/attachments/refresh-urls",
        body: { attachment_urls: [target.url] },
      });
      const refreshedList = parseRefreshedUrlsResponse(rawRefreshed);
      const hit = refreshedList[0]?.refreshed;
      if (hit !== undefined) {
        downloadUrl = hit;
        refreshedUrl = true;
      }
    }
  }

  const safeFilename = sanitizeAttachmentFilename(target.filename);
  const extLower = path.extname(safeFilename).toLowerCase();
  if (policy.limits.blockExecutableAttachments && EXECUTABLE_EXTENSIONS.has(extLower)) {
    throw new AttachmentSecurityError(
      "EXECUTABLE_ATTACHMENT_BLOCKED",
      `Blocked attachment with executable/script extension "${extLower}" (policy.limits.blockExecutableAttachments=true).`,
    );
  }

  const fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  const bytes = await downloadAllowlistedBytes(
    downloadUrl,
    policy.limits.maxAttachmentBytes,
    fetchImpl,
  );

  const magic = inspectMagicBytes(bytes);
  if (policy.limits.blockExecutableAttachments && magic.isExecutable) {
    throw new AttachmentSecurityError(
      "EXECUTABLE_ATTACHMENT_BLOCKED",
      `Blocked attachment with executable magic signature (${magic.detectedType}).`,
    );
  }

  const warnings: string[] = [];
  if (
    target.contentType !== undefined &&
    magic.detectedType !== "application/octet-stream" &&
    !target.contentType.toLowerCase().startsWith(magic.detectedType)
  ) {
    warnings.push(
      `mime_mismatch: declared "${target.contentType}", detected "${magic.detectedType}".`,
    );
  }

  const sha256 = createHash("sha256").update(bytes).digest("hex");
  assertNonSymlinkDir(options.stagingDir, "STAGING_DIR_SYMLINK", "staging directory");
  mkdirSync(options.stagingDir, { recursive: true, mode: 0o700 });
  assertNonSymlinkDir(options.stagingDir, "STAGING_DIR_SYMLINK", "staging directory");
  if (process.platform !== "win32") {
    chmodSync(options.stagingDir, 0o700);
  }

  const stagedFileName = `${sha256.slice(0, 12)}_${safeFilename}`;
  const stagedPath = path.join(options.stagingDir, stagedFileName);
  try {
    const existing = lstatSync(stagedPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new AttachmentSecurityError("STAGING_SYMLINK", "Refusing to overwrite symlinked staged file.");
    }
  } catch (error) {
    if (!isEnoent(error)) throw error;
  }

  const tmpPath = `${stagedPath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
  writeFileSync(tmpPath, bytes, { mode: 0o600, flag: "wx" });
  if (process.platform !== "win32") {
    chmodSync(tmpPath, 0o600);
  }
  renameSync(tmpPath, stagedPath);

  // Prune and verify retention BEFORE copying to browser_sandbox/references.
  pruneStagingDirectory(options.stagingDir, policy.limits, nowMs);
  if (!existsSync(stagedPath) || statSync(stagedPath).size !== bytes.byteLength) {
    throw new AttachmentSecurityError(
      "STAGING_QUOTA_EXCEEDED",
      "Staged file could not be retained within policy.limits.maxStagingTotalBytes.",
    );
  }

  let browserRefPath: string | undefined;
  if (options.copyToBrowserRefArtifactDir !== undefined) {
    browserRefPath = copyStagedToBrowserRef(
      stagedPath,
      stagedFileName,
      options.copyToBrowserRefArtifactDir,
      options.allowedBrowserRefRootDir,
    );
  }

  return {
    attachmentId: target.id,
    channelId: channel.id,
    messageId: options.messageId,
    originalFilename: target.filename,
    safeFilename,
    stagedPath,
    ...(browserRefPath !== undefined ? { browserRefPath } : {}),
    sizeBytes: bytes.byteLength,
    sha256,
    ...(target.contentType !== undefined ? { declaredContentType: target.contentType } : {}),
    detectedType: magic.detectedType,
    warnings,
    refreshedUrl,
  };
}
