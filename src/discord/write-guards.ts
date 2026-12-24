// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { createHash, randomBytes } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";

import type { PolicyLimits } from "../config/policy.ts";
import { redactText } from "../security/redaction.ts";
import type { MultipartFileEntry } from "./client.ts";

export interface OutboundEmbedField {
  readonly name: string;
  readonly value: string;
  readonly inline?: boolean | undefined;
}

export interface OutboundEmbedInput {
  readonly title?: string | undefined;
  readonly description?: string | undefined;
  readonly url?: string | undefined;
  readonly color?: number | undefined;
  readonly footerText?: string | undefined;
  readonly timestamp?: string | undefined;
  readonly fields?: readonly OutboundEmbedField[] | undefined;
}

export interface DiscordApiEmbedPayload {
  readonly title?: string | undefined;
  readonly description?: string | undefined;
  readonly url?: string | undefined;
  readonly color?: number | undefined;
  readonly footer?: { readonly text: string } | undefined;
  readonly timestamp?: string | undefined;
  readonly fields?: readonly OutboundEmbedField[] | undefined;
}

export class WriteGuardError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "WriteGuardError";
    this.code = code;
  }
}

export function assertNoOutboundSecrets(value: string, fieldLabel: string): void {
  const redacted = redactText(value);
  if (redacted.secretsRedacted > 0) {
    throw new WriteGuardError(
      "OUTBOUND_SECRET_BLOCKED",
      `Refusing outbound Discord write: detected potential secret/token pattern in ${fieldLabel}.`,
    );
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function nonEmptyTrimmed(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

const ISO8601_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * Splits a long Markdown message into Discord-safe chunks (guaranteed <= maxChars) while preserving
 * open/closed backtick code fences (matching exact opening backtick count) across chunk boundaries.
 */
export function chunkDiscordMessage(
  content: string,
  maxChunks = 5,
  maxChars = 2000,
): readonly string[] {
  const trimmed = content.trim();
  if (trimmed.length === 0) {
    throw new WriteGuardError("EMPTY_CONTENT", "Discord message content must be non-empty.");
  }
  if (trimmed.length <= maxChars) {
    return [trimmed];
  }

  const chunks: string[] = [];
  const lines = trimmed.split("\n");
  let current = "";
  let openFenceTicks: string | null = null;
  let openFenceHeader: string | null = null;

  const closingReserve = (): number =>
    openFenceTicks !== null ? openFenceTicks.length + 1 : 0; // "\n" + ticks

  const openingPrefix = (): string =>
    openFenceHeader !== null ? `${openFenceHeader}\n` : "";

  const flushChunk = (): void => {
    let out = current.trimEnd();
    if (openFenceTicks !== null) {
      out = out.length > 0 ? `${out}\n${openFenceTicks}` : openFenceTicks;
    }
    if (out.length > 0) {
      chunks.push(out);
    }
    current = openingPrefix();
  };

  const inspectFenceTransition = (
    line: string,
  ): { readonly nextTicks: string | null; readonly nextHeader: string | null } => {
    const match = /^\s*(`{3,})(.*)$/.exec(line);
    if (match === null) {
      return { nextTicks: openFenceTicks, nextHeader: openFenceHeader };
    }
    const ticks = match[1]!;
    const rawInfo = (match[2] ?? "").trim();
    if (openFenceTicks === null) {
      // Cap reopened fence header length so reopening can never starve chunk budget
      const safeTicks = ticks.slice(0, 12);
      const safeInfo = rawInfo.slice(0, 32);
      return { nextTicks: safeTicks, nextHeader: `${safeTicks}${safeInfo}` };
    }
    if (ticks.length >= openFenceTicks.length && rawInfo.length === 0) {
      return { nextTicks: null, nextHeader: null };
    }
    return { nextTicks: openFenceTicks, nextHeader: openFenceHeader };
  };

  for (const line of lines) {
    const transition = inspectFenceTransition(line);
    const postReserve = transition.nextTicks !== null ? transition.nextTicks.length + 1 : 0;
    const neededPrefix = current.length === 0 || current.endsWith("\n") ? "" : "\n";

    // Check if adding this line (plus post-line closing fence reserve) fits in current chunk
    if (current.length + neededPrefix.length + line.length + postReserve <= maxChars) {
      current = `${current}${neededPrefix}${line}`;
      openFenceTicks = transition.nextTicks;
      openFenceHeader = transition.nextHeader;
      continue;
    }

    // Flush current content if we already have non-header text in current chunk
    if (current.length > openingPrefix().length) {
      flushChunk();
    }

    // Re-check if whole line fits on fresh chunk
    const freshPrefix = current.length === 0 || current.endsWith("\n") ? "" : "\n";
    if (current.length + freshPrefix.length + line.length + postReserve <= maxChars) {
      current = `${current}${freshPrefix}${line}`;
      openFenceTicks = transition.nextTicks;
      openFenceHeader = transition.nextHeader;
      continue;
    }

    // Hard-split oversized single line within exact available budget
    let remaining = line;
    while (remaining.length > 0) {
      const sep = current.length === 0 || current.endsWith("\n") ? "" : "\n";
      const budget = maxChars - current.length - sep.length - closingReserve();
      if (budget <= 0) {
        flushChunk();
        continue;
      }
      const piece = remaining.slice(0, budget);
      current = `${current}${sep}${piece}`;
      remaining = remaining.slice(piece.length);
      if (remaining.length > 0) {
        flushChunk();
      }
    }
    openFenceTicks = transition.nextTicks;
    openFenceHeader = transition.nextHeader;
  }

  if (current.trim().length > 0) {
    let finalOut = current.trimEnd();
    if (openFenceTicks !== null && !finalOut.endsWith(openFenceTicks)) {
      finalOut = `${finalOut}\n${openFenceTicks}`;
    }
    chunks.push(finalOut);
  }

  for (const chunk of chunks) {
    if (chunk.length > maxChars) {
      throw new WriteGuardError(
        "CHUNK_SIZE_INVARIANT",
        `Chunk exceeded Discord ${maxChars}-character limit (${chunk.length} chars).`,
      );
    }
  }

  if (chunks.length > maxChunks) {
    throw new WriteGuardError(
      "MESSAGE_CHUNKS_EXCEEDED",
      `Message splits into ${chunks.length} chunks, exceeding policy limit of ${maxChunks} chunks.`,
    );
  }
  return chunks;
}

export function validateOutboundEmbeds(
  embeds: readonly OutboundEmbedInput[] | undefined,
): readonly DiscordApiEmbedPayload[] {
  if (embeds === undefined || embeds.length === 0) return [];
  if (embeds.length > 10) {
    throw new WriteGuardError("EMBED_LIMIT", "Discord allows at most 10 embeds per message.");
  }

  let totalChars = 0;
  const out: DiscordApiEmbedPayload[] = [];

  for (let i = 0; i < embeds.length; i += 1) {
    const e = embeds[i]!;
    const title = nonEmptyTrimmed(e.title);
    const description = nonEmptyTrimmed(e.description);
    const footerText = nonEmptyTrimmed(e.footerText);
    const url = nonEmptyTrimmed(e.url);
    const timestamp = nonEmptyTrimmed(e.timestamp);

    if (title !== undefined) {
      if (title.length > 256) {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} title exceeds 256 characters.`);
      }
      assertNoOutboundSecrets(title, `embed[${i}].title`);
      totalChars += title.length;
    }
    if (description !== undefined) {
      if (description.length > 4096) {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} description exceeds 4096 characters.`);
      }
      assertNoOutboundSecrets(description, `embed[${i}].description`);
      totalChars += description.length;
    }
    if (footerText !== undefined) {
      if (footerText.length > 2048) {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} footer exceeds 2048 characters.`);
      }
      assertNoOutboundSecrets(footerText, `embed[${i}].footer`);
      totalChars += footerText.length;
    }
    if (url !== undefined) {
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch (error) {
        void error;
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} url is invalid.`);
      }
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} url must use http(s).`);
      }
      assertNoOutboundSecrets(url, `embed[${i}].url`);
    }
    if (timestamp !== undefined) {
      if (
        timestamp.length > 64 ||
        !ISO8601_TIMESTAMP_RE.test(timestamp) ||
        !Number.isFinite(Date.parse(timestamp))
      ) {
        throw new WriteGuardError(
          "EMBED_INVALID",
          `Embed #${i + 1} timestamp must be a valid ISO8601 timestamp.`,
        );
      }
      assertNoOutboundSecrets(timestamp, `embed[${i}].timestamp`);
    }
    if (e.color !== undefined) {
      if (!Number.isInteger(e.color) || e.color < 0 || e.color > 0xffffff) {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} color must be 0..0xffffff.`);
      }
    }

    const fields = e.fields ?? [];
    if (fields.length > 25) {
      throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} exceeds 25 fields.`);
    }
    const cleanFields: OutboundEmbedField[] = [];
    for (let fIdx = 0; fIdx < fields.length; fIdx += 1) {
      const f = fields[fIdx]!;
      const name = f.name.trim();
      const value = f.value.trim();
      if (name.length === 0 || name.length > 256) {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} field #${fIdx + 1} name must be 1..256 chars.`);
      }
      if (value.length === 0 || value.length > 1024) {
        throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} field #${fIdx + 1} value must be 1..1024 chars.`);
      }
      assertNoOutboundSecrets(name, `embed[${i}].fields[${fIdx}].name`);
      assertNoOutboundSecrets(value, `embed[${i}].fields[${fIdx}].value`);
      totalChars += name.length + value.length;
      cleanFields.push({
        name,
        value,
        ...(f.inline !== undefined ? { inline: f.inline } : {}),
      });
    }

    if (
      title === undefined &&
      description === undefined &&
      cleanFields.length === 0 &&
      footerText === undefined
    ) {
      throw new WriteGuardError("EMBED_INVALID", `Embed #${i + 1} must contain at least a title, description, footer, or field.`);
    }

    out.push({
      ...(title !== undefined ? { title } : {}),
      ...(description !== undefined ? { description } : {}),
      ...(url !== undefined ? { url } : {}),
      ...(e.color !== undefined ? { color: e.color } : {}),
      ...(footerText !== undefined ? { footer: { text: footerText } } : {}),
      ...(timestamp !== undefined ? { timestamp } : {}),
      ...(cleanFields.length > 0 ? { fields: cleanFields } : {}),
    });
  }

  if (totalChars > 6000) {
    throw new WriteGuardError(
      "EMBED_LIMIT",
      `Total embed text (${totalChars} chars) exceeds Discord's 6000-character limit.`,
    );
  }
  return out;
}

const BLOCKED_UPLOAD_BASENAMES: ReadonlySet<string> = new Set([
  ".env",
  ".npmrc",
  ".netrc",
  ".pypirc",
  ".git-credentials",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  "auth.json",
  "credentials.json",
  "secrets.json",
  "kubeconfig",
  "policy.json",
  "token",
]);

const BLOCKED_UPLOAD_EXTENSIONS: ReadonlySet<string> = new Set([
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".kdbx",
]);

function containsDirtyroomSegment(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  return /(?:^|\/)\.dirtyroom(?:\/|$)/i.test(normalized);
}

function sanitizeUploadFilename(name: string): string {
  const cleaned = name
    .replace(/[\u0000-\u001f\u007f"\\/]/g, "_")
    .trim();
  return cleaned.length > 0 ? cleaned.slice(0, 120) : "attachment.bin";
}

function looksBinary(buf: Buffer): boolean {
  const inspectLen = Math.min(buf.byteLength, 8192);
  for (let i = 0; i < inspectLen; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export interface PreparedUploadFile extends MultipartFileEntry {
  readonly sizeBytes: number;
  readonly sha256: string;
}

export function prepareOutboundAttachments(
  filePaths: readonly string[] | undefined,
  options: {
    readonly maxUploadBytes: number;
    readonly allowedUploadRootDir?: string | undefined;
    readonly requireUploadRoot?: boolean | undefined;
  },
): readonly PreparedUploadFile[] {
  if (filePaths === undefined || filePaths.length === 0) return [];
  if (filePaths.length > 5) {
    throw new WriteGuardError("UPLOAD_LIMIT", "At most 5 file attachments are allowed per message.");
  }
  if (options.requireUploadRoot && options.allowedUploadRootDir === undefined) {
    throw new WriteGuardError(
      "UPLOAD_ROOT_REQUIRED",
      "File uploads via MCP require DISCORD_UPLOAD_ROOT to be configured on the server.",
    );
  }

  let realRoot: string | undefined;
  if (options.allowedUploadRootDir !== undefined) {
    try {
      realRoot = realpathSync(options.allowedUploadRootDir);
    } catch (error) {
      throw new WriteGuardError(
        "UPLOAD_ROOT_INVALID",
        `Configured DISCORD_UPLOAD_ROOT is inaccessible: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const prepared: PreparedUploadFile[] = [];
  let cumulativeBytes = 0;

  for (const rawPath of filePaths) {
    if (containsDirtyroomSegment(rawPath)) {
      throw new WriteGuardError("UPLOAD_DIRTYROOM_BLOCKED", "Refusing upload from quarantined .dirtyroom/ path.");
    }

    let stat;
    try {
      stat = lstatSync(rawPath);
    } catch (error) {
      throw new WriteGuardError(
        "UPLOAD_NOT_FOUND",
        `Upload file not accessible: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new WriteGuardError("UPLOAD_INVALID_FILE", "Refusing symlink or non-regular upload file.");
    }

    const realFile = realpathSync(rawPath);
    if (containsDirtyroomSegment(realFile)) {
      throw new WriteGuardError("UPLOAD_DIRTYROOM_BLOCKED", "Refusing upload resolving into quarantined .dirtyroom/ path.");
    }
    if (realRoot !== undefined) {
      const rel = path.relative(realRoot, realFile);
      if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
        throw new WriteGuardError(
          "UPLOAD_OUTSIDE_ROOT",
          "Upload file is outside the configured DISCORD_UPLOAD_ROOT directory.",
        );
      }
    }

    const baseName = path.basename(realFile);
    const lowerBase = baseName.toLowerCase();
    const ext = path.extname(lowerBase);
    if (
      BLOCKED_UPLOAD_BASENAMES.has(lowerBase) ||
      lowerBase.startsWith(".env.") ||
      BLOCKED_UPLOAD_EXTENSIONS.has(ext)
    ) {
      throw new WriteGuardError(
        "UPLOAD_SECRET_FILE_BLOCKED",
        `Refusing upload of sensitive credential file "${baseName}".`,
      );
    }

    if (stat.size > options.maxUploadBytes) {
      throw new WriteGuardError(
        "UPLOAD_TOO_LARGE",
        `Upload "${baseName}" (${stat.size} bytes) exceeds policy limit (${options.maxUploadBytes} bytes).`,
      );
    }

    const buf = readFileSync(realFile);
    cumulativeBytes += buf.byteLength;
    if (buf.byteLength > options.maxUploadBytes || cumulativeBytes > options.maxUploadBytes) {
      throw new WriteGuardError(
        "UPLOAD_TOO_LARGE",
        `Upload size (${cumulativeBytes} cumulative bytes) exceeds policy limit (${options.maxUploadBytes} bytes).`,
      );
    }

    // Scan ALL non-binary uploads (yaml, toml, sh, ts, extensionless, etc.) for embedded secrets
    if (!looksBinary(buf)) {
      assertNoOutboundSecrets(buf.toString("utf8"), `attachment(${baseName})`);
    }

    prepared.push({
      filename: sanitizeUploadFilename(baseName),
      bytes: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength),
      sizeBytes: buf.byteLength,
      sha256: createHash("sha256").update(buf).digest("hex"),
    });
  }

  return prepared;
}

interface ConfirmEntry {
  readonly tool: string;
  readonly channelId: string;
  readonly payloadHash: string;
  readonly expiresAtMs: number;
}

export interface WriteGuardOptions {
  readonly now?: (() => number) | undefined;
  readonly confirmTtlMs?: number | undefined;
  readonly maxTrackedChannels?: number | undefined;
  readonly maxDuplicateEntries?: number | undefined;
  readonly maxConfirmTokens?: number | undefined;
}

export class OutboundWriteGuard {
  private readonly now: () => number;
  private readonly confirmTtlMs: number;
  private readonly maxTrackedChannels: number;
  private readonly maxDuplicateEntries: number;
  private readonly maxConfirmTokens: number;

  private readonly channelWrites = new Map<string, number[]>();
  private readonly recentFingerprints = new Map<string, number>();
  private readonly confirmTokens = new Map<string, ConfirmEntry>();

  constructor(options?: WriteGuardOptions) {
    this.now = options?.now ?? (() => Date.now());
    this.confirmTtlMs = Math.max(5_000, options?.confirmTtlMs ?? 5 * 60 * 1000);
    this.maxTrackedChannels = Math.max(16, options?.maxTrackedChannels ?? 256);
    this.maxDuplicateEntries = Math.max(32, options?.maxDuplicateEntries ?? 512);
    this.maxConfirmTokens = Math.max(16, options?.maxConfirmTokens ?? 128);
  }

  mintConfirmToken(
    tool: string,
    channelId: string,
    payloadHash: string,
  ): { readonly confirmToken: string; readonly confirmExpiresAt: string } {
    this.pruneConfirmTokens();
    const token = randomBytes(18).toString("base64url");
    const expiresAtMs = this.now() + this.confirmTtlMs;
    this.confirmTokens.set(token, { tool, channelId, payloadHash, expiresAtMs });
    while (this.confirmTokens.size > this.maxConfirmTokens) {
      const oldest = this.confirmTokens.keys().next().value;
      if (oldest === undefined) break;
      this.confirmTokens.delete(oldest);
    }
    return {
      confirmToken: token,
      confirmExpiresAt: new Date(expiresAtMs).toISOString(),
    };
  }

  consumeConfirmToken(
    token: string | undefined,
    tool: string,
    channelId: string,
    payloadHash: string,
  ): void {
    this.pruneConfirmTokens();
    if (token === undefined || token.trim().length === 0) {
      throw new WriteGuardError(
        "CONFIRM_TOKEN_REQUIRED",
        "Live MCP write requires a confirmToken from a dryRun=true preview (policy.limits.requireDryRunConfirmation=true).",
      );
    }
    const entry = this.confirmTokens.get(token);
    if (entry === undefined) {
      throw new WriteGuardError(
        "CONFIRM_TOKEN_INVALID",
        "Invalid, expired, or already-used confirmToken. Re-run with dryRun=true to mint a fresh preview token.",
      );
    }
    if (entry.expiresAtMs < this.now()) {
      this.confirmTokens.delete(token);
      throw new WriteGuardError(
        "CONFIRM_TOKEN_EXPIRED",
        "confirmToken has expired. Re-run with dryRun=true to mint a fresh preview token.",
      );
    }
    if (entry.tool !== tool || entry.channelId !== channelId || entry.payloadHash !== payloadHash) {
      throw new WriteGuardError(
        "CONFIRM_TOKEN_MISMATCH",
        "confirmToken does not match the requested tool, channel, or payload.",
      );
    }
    this.confirmTokens.delete(token);
  }

  assertWriteAllowed(
    channelId: string,
    action: string,
    payloadHash: string,
    limits: Pick<PolicyLimits, "maxWritesPerMinute" | "duplicateWindowSeconds">,
    options?: {
      readonly slotCount?: number | undefined;
      readonly allowDuplicate?: boolean | undefined;
      readonly idempotencyKey?: string | undefined;
    },
  ): void {
    const nowMs = this.now();
    const slots = Math.max(1, options?.slotCount ?? 1);

    const cutoffMinute = nowMs - 60_000;
    const timestamps = (this.channelWrites.get(channelId) ?? []).filter((ts) => ts > cutoffMinute);
    if (timestamps.length + slots > limits.maxWritesPerMinute) {
      throw new WriteGuardError(
        "WRITE_RATE_LIMIT",
        `Channel ${channelId} would exceed local outbound spam cap (${limits.maxWritesPerMinute} writes/minute; current=${timestamps.length}, requested=${slots}).`,
      );
    }

    const dupWindowMs = limits.duplicateWindowSeconds * 1000;
    this.pruneDuplicates(nowMs - dupWindowMs);
    const keyPart = options?.idempotencyKey ? `key:${options.idempotencyKey}` : `hash:${payloadHash}`;
    const fpKey = `${channelId}:${action}:${keyPart}`;
    const lastSeen = this.recentFingerprints.get(fpKey);
    if (options?.allowDuplicate !== true && lastSeen !== undefined && nowMs - lastSeen < dupWindowMs) {
      throw new WriteGuardError(
        "DUPLICATE_WRITE_BLOCKED",
        `Identical outbound ${action} to channel ${channelId} was sent within the last ${limits.duplicateWindowSeconds}s (pass allowDuplicate=true or a distinct idempotencyKey to override).`,
      );
    }
  }

  recordOutboundWrite(
    channelId: string,
    action: string,
    payloadHash: string,
    options?: {
      readonly slotCount?: number | undefined;
      readonly idempotencyKey?: string | undefined;
    },
  ): void {
    const nowMs = this.now();
    const slots = Math.max(1, options?.slotCount ?? 1);
    const cutoffMinute = nowMs - 60_000;
    const timestamps = (this.channelWrites.get(channelId) ?? []).filter((ts) => ts > cutoffMinute);
    for (let i = 0; i < slots; i += 1) {
      timestamps.push(nowMs);
    }
    this.channelWrites.delete(channelId);
    this.channelWrites.set(channelId, timestamps);
    while (this.channelWrites.size > this.maxTrackedChannels) {
      const oldest = this.channelWrites.keys().next().value;
      if (oldest === undefined) break;
      this.channelWrites.delete(oldest);
    }

    const keyPart = options?.idempotencyKey ? `key:${options.idempotencyKey}` : `hash:${payloadHash}`;
    const fpKey = `${channelId}:${action}:${keyPart}`;
    this.recentFingerprints.delete(fpKey);
    this.recentFingerprints.set(fpKey, nowMs);
    while (this.recentFingerprints.size > this.maxDuplicateEntries) {
      const oldest = this.recentFingerprints.keys().next().value;
      if (oldest === undefined) break;
      this.recentFingerprints.delete(oldest);
    }
  }

  assertAndRecordOutboundWrite(
    channelId: string,
    action: string,
    payloadHash: string,
    limits: Pick<PolicyLimits, "maxWritesPerMinute" | "duplicateWindowSeconds">,
    options?: {
      readonly slotCount?: number | undefined;
      readonly allowDuplicate?: boolean | undefined;
      readonly idempotencyKey?: string | undefined;
    },
  ): void {
    this.assertWriteAllowed(channelId, action, payloadHash, limits, options);
    this.recordOutboundWrite(channelId, action, payloadHash, options);
  }

  private pruneConfirmTokens(): void {
    const nowMs = this.now();
    for (const [k, v] of this.confirmTokens) {
      if (v.expiresAtMs < nowMs) this.confirmTokens.delete(k);
    }
  }

  private pruneDuplicates(cutoffMs: number): void {
    for (const [k, ts] of this.recentFingerprints) {
      if (ts < cutoffMs) this.recentFingerprints.delete(k);
    }
  }
}
