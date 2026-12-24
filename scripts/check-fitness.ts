#!/usr/bin/env bun
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { userInfo } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript";

export type FitnessRule =
  | "import-cycle"
  | "layer-boundary"
  | "file-size-ceiling"
  | "no-any"
  | "no-ts-suppression"
  | "no-empty-catch"
  | "no-commonjs"
  | "zero-runtime-deps"
  | "oss-hygiene";

export interface FitnessViolation {
  readonly rule: FitnessRule;
  readonly file: string;
  readonly line: number | null;
  readonly column: number | null;
  readonly message: string;
  readonly detail?: string | undefined;
}

export interface FitnessSummary {
  readonly srcFilesChecked: number;
  readonly testFilesChecked: number;
  readonly scriptFilesChecked: number;
  readonly docFilesChecked: number;
  readonly totalFilesChecked: number;
  readonly importEdgeCount: number;
  readonly maxSrcFileLines: number;
  readonly maxSrcFilePath: string | null;
  readonly violationCount: number;
}

export interface FitnessReport {
  readonly ok: boolean;
  readonly rootDir: string;
  readonly summary: FitnessSummary;
  readonly violations: readonly FitnessViolation[];
}

export const DEFAULT_MAX_SRC_LINES = 850;
export const DEFAULT_MAX_SCRIPT_LINES = 1200;

const ROOT_DOC_FILES: readonly string[] = ["README.md", "AGENTS.md"];
const GENERIC_DOC_USERNAMES: ReadonlySet<string> = new Set([
  "<user>", "<username>", "user", "alice", "bob", "dev", "example", "runner", "runneradmin", "admin", "test",
]);
const HOME_DIR_PATH_PATTERN =
  /(?:\/home\/|\/Users\/|[A-Za-z]:\\{1,2}[Uu]sers\\{1,2})([A-Za-z0-9._-]+)/g;
const TS_SUPPRESSION_PATTERN = /@ts-(?:ignore|expect-error|nocheck)\b/g;

// Intra-src architectural layer ranks (strictly monotonic: callerRank >= calleeRank).
function getSrcLayerRank(relPath: string): number {
  if (
    relPath.startsWith("src/config/") ||
    relPath.startsWith("src/security/") ||
    relPath === "src/discord/permissions.ts" ||
    relPath === "src/discord/types.ts" ||
    relPath === "src/discord/validation.ts"
  ) {
    return 0;
  }
  if (
    relPath.startsWith("src/auth/") ||
    relPath === "src/discord/rate-limiter.ts" ||
    relPath === "src/discord/client.ts"
  ) {
    return 1;
  }
  if (relPath.startsWith("src/discord/")) {
    return 2;
  }
  if (
    relPath.startsWith("src/telemetry/") ||
    relPath.startsWith("src/mcp/") ||
    relPath.startsWith("src/commands/")
  ) {
    return 3;
  }
  return 4;
}

function addViolation(
  violations: FitnessViolation[],
  rule: FitnessRule,
  file: string,
  message: string,
  loc?: { readonly line: number | null; readonly column: number | null },
  detail?: string,
): void {
  violations.push({
    rule,
    file,
    line: loc?.line ?? null,
    column: loc?.column ?? null,
    message,
    ...(detail !== undefined ? { detail } : {}),
  });
}

function toPosixPath(filePath: string): string {
  return filePath.split(path.sep).join("/");
}

function countLines(content: string): number {
  if (content.length === 0) return 0;
  const trimmed = content.endsWith("\n") ? content.slice(0, -1) : content;
  return trimmed.length === 0 ? 1 : trimmed.split("\n").length;
}

function detectHostUsername(): string | null {
  const envUser = (process.env["USER"] ?? process.env["USERNAME"] ?? "").trim();
  if (envUser.length > 0) return envUser;
  try {
    const infoName = userInfo().username.trim();
    return infoName.length > 0 ? infoName : null;
  } catch (error) {
    void error;
    return null;
  }
}

function scanDirectoryFiles(
  rootDir: string,
  subDir: string,
  extensions: readonly string[],
  flagDirtyroom: boolean,
): { readonly files: readonly string[]; readonly dirtyroomPaths: readonly string[] } {
  const startAbs = path.join(rootDir, subDir);
  if (!existsSync(startAbs)) return { files: [], dirtyroomPaths: [] };
  try {
    if (!statSync(startAbs).isDirectory()) return { files: [], dirtyroomPaths: [] };
  } catch (error) {
    void error;
    return { files: [], dirtyroomPaths: [] };
  }

  const files: string[] = [];
  const dirtyroomPaths: string[] = [];

  function walk(absDir: string, relDir: string): void {
    const entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
      const nextAbs = path.join(absDir, entry.name);
      const nextRel = relDir.length > 0 ? `${relDir}/${entry.name}` : entry.name;
      if (flagDirtyroom && entry.name.toLowerCase() === ".dirtyroom") {
        dirtyroomPaths.push(nextRel);
        continue;
      }
      if (entry.isDirectory()) {
        walk(nextAbs, nextRel);
      } else if (entry.isFile() && extensions.some((ext) => entry.name.endsWith(ext))) {
        files.push(nextRel);
      }
    }
  }

  walk(startAbs, toPosixPath(subDir));
  files.sort((a, b) => a.localeCompare(b));
  dirtyroomPaths.sort((a, b) => a.localeCompare(b));
  return { files, dirtyroomPaths };
}

function getLineCol(sourceFile: ts.SourceFile, pos: number): { readonly line: number; readonly column: number } {
  const lc = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function unwrapParens(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (ts.isParenthesizedExpression(current)) current = current.expression;
  return current;
}

function isEffectivelyEmptyBlock(block: ts.Block): boolean {
  return block.statements.every(
    (stmt) => ts.isEmptyStatement(stmt) || (ts.isBlock(stmt) && isEffectivelyEmptyBlock(stmt)),
  );
}

interface RelativeSpecifierNode {
  readonly specifier: string;
  readonly line: number;
  readonly column: number;
}

function analyzeTypeScriptFile(
  relPath: string,
  content: string,
  collectRelativeImports: boolean,
  violations: FitnessViolation[],
): readonly RelativeSpecifierNode[] {
  const sourceFile = ts.createSourceFile(relPath, content, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const relativeImports: RelativeSpecifierNode[] = [];

  const recordSpecifier = (specifier: string, node: ts.Node): void => {
    if (collectRelativeImports && specifier.startsWith(".")) {
      const { line, column } = getLineCol(sourceFile, node.getStart(sourceFile));
      relativeImports.push({ specifier, line, column });
    }
  };

  function visit(node: ts.Node): void {
    const loc = (): { readonly line: number; readonly column: number } =>
      getLineCol(sourceFile, node.getStart(sourceFile));

    if (node.kind === ts.SyntaxKind.AnyKeyword) {
      addViolation(violations, "no-any", relPath, "Disallowed 'any' type annotation or assertion.", loc());
    } else if (ts.isCatchClause(node) && isEffectivelyEmptyBlock(node.block)) {
      addViolation(violations, "no-empty-catch", relPath, "Empty catch block swallows errors silently.", loc());
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      addViolation(violations, "no-commonjs", relPath, "CommonJS import = require(...) is disallowed.", loc());
    } else if (ts.isCallExpression(node)) {
      const callee = unwrapParens(node.expression);
      if (ts.isIdentifier(callee) && callee.text === "require") {
        addViolation(violations, "no-commonjs", relPath, "CommonJS require(...) is disallowed.", loc());
      } else if (node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length >= 1) {
        const firstArg = node.arguments[0];
        if (firstArg !== undefined && ts.isStringLiteralLike(firstArg)) {
          recordSpecifier(firstArg.text, firstArg);
        }
      }
    } else if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const base = unwrapParens(node.expression);
      if (
        ts.isIdentifier(base) &&
        base.text === "module" &&
        ts.isPropertyAccessExpression(node) &&
        node.name.text === "exports"
      ) {
        addViolation(violations, "no-commonjs", relPath, "CommonJS module.exports is disallowed.", loc());
      }
    } else if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
      recordSpecifier(node.moduleSpecifier.text, node.moduleSpecifier);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier !== undefined &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      recordSpecifier(node.moduleSpecifier.text, node.moduleSpecifier);
    }
    ts.forEachChild(node, visit);
  }

  visit(sourceFile);

  const seenRangeStarts = new Set<number>();
  const inspectRanges = (ranges: readonly ts.CommentRange[] | undefined): void => {
    if (ranges === undefined) return;
    for (const range of ranges) {
      if (seenRangeStarts.has(range.pos)) continue;
      seenRangeStarts.add(range.pos);
      const text = content.slice(range.pos, range.end);
      const regex = new RegExp(TS_SUPPRESSION_PATTERN.source, TS_SUPPRESSION_PATTERN.flags);
      let match = regex.exec(text);
      while (match !== null) {
        addViolation(
          violations,
          "no-ts-suppression",
          relPath,
          `Disallowed suppression directive "${match[0]}".`,
          getLineCol(sourceFile, range.pos + match.index),
        );
        match = regex.exec(text);
      }
    }
  };
  function walkTokens(node: ts.Node): void {
    inspectRanges(ts.getLeadingCommentRanges(content, node.pos));
    inspectRanges(ts.getTrailingCommentRanges(content, node.end));
    for (const child of node.getChildren(sourceFile)) walkTokens(child);
  }
  walkTokens(sourceFile);

  return relativeImports;
}

function resolveRelativeSrcImport(
  fromRelPath: string,
  specifier: string,
  srcFileSet: ReadonlySet<string>,
): { readonly normalizedTarget: string; readonly resolvedSrcFile: string | null; readonly outsideSrc: boolean } {
  const posixSpecifier = specifier.replace(/\\/g, "/");
  const rawTarget = path.posix.normalize(path.posix.join(path.posix.dirname(fromRelPath), posixSpecifier));
  const normalizedTarget = rawTarget.length > 1 ? rawTarget.replace(/\/+$/, "") : rawTarget;
  const outsideSrc =
    normalizedTarget === "tests" ||
    normalizedTarget.startsWith("tests/") ||
    normalizedTarget === "scripts" ||
    normalizedTarget.startsWith("scripts/");
  const candidates = [normalizedTarget];
  if (!normalizedTarget.endsWith(".ts")) candidates.push(`${normalizedTarget}.ts`, `${normalizedTarget}/index.ts`);
  if (normalizedTarget.endsWith(".js")) candidates.push(`${normalizedTarget.slice(0, -3)}.ts`);
  return {
    normalizedTarget,
    resolvedSrcFile: candidates.find((c) => srcFileSet.has(c)) ?? null,
    outsideSrc,
  };
}

function detectImportCycles(graph: ReadonlyMap<string, readonly string[]>, violations: FitnessViolation[]): void {
  const state = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const stackIndex = new Map<string, number>();
  const seen = new Set<string>();
  const nodes = [...graph.keys()].sort((a, b) => a.localeCompare(b));
  for (const n of nodes) state.set(n, 0);

  function dfs(cur: string): void {
    state.set(cur, 1);
    stackIndex.set(cur, stack.length);
    stack.push(cur);
    for (const nxt of graph.get(cur) ?? []) {
      const st = state.get(nxt) ?? 0;
      if (st === 1) {
        const slice = stack.slice(stackIndex.get(nxt) ?? 0);
        const cyclePath = [...slice, slice[0] ?? cur].join(" -> ");
        if (!seen.has(cyclePath)) {
          seen.add(cyclePath);
          addViolation(violations, "import-cycle", slice[0] ?? cur, `Import cycle detected: ${cyclePath}`);
        }
      } else if (st === 0) {
        dfs(nxt);
      }
    }
    stack.pop();
    stackIndex.delete(cur);
    state.set(cur, 2);
  }

  for (const n of nodes) {
    if (state.get(n) === 0) dfs(n);
  }
}

function checkZeroRuntimeDeps(rootDir: string, violations: FitnessViolation[]): void {
  const pkgPath = path.join(rootDir, "package.json");
  if (!existsSync(pkgPath)) {
    addViolation(violations, "zero-runtime-deps", "package.json", "Missing package.json.");
    return;
  }
  const parsed: unknown = JSON.parse(readFileSync(pkgPath, "utf8"));
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    addViolation(violations, "zero-runtime-deps", "package.json", "package.json must be a JSON object.");
    return;
  }
  const deps = (parsed as Record<string, unknown>)["dependencies"];
  if (deps !== undefined && typeof deps === "object" && deps !== null && !Array.isArray(deps)) {
    const names = Object.keys(deps as Record<string, unknown>);
    if (names.length > 0) {
      addViolation(violations, "zero-runtime-deps", "package.json", `Disallowed runtime dependencies: ${names.join(", ")}.`);
    }
  }
}

function checkOssHygieneContent(
  relPath: string,
  content: string,
  nonGenericHostUserLower: string | null,
  violations: FitnessViolation[],
  checkGenericHomePaths = true,
): void {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i] ?? "";
    const regex = new RegExp(HOME_DIR_PATH_PATTERN.source, HOME_DIR_PATH_PATTERN.flags);
    let match = regex.exec(lineText);
    while (match !== null) {
      const capturedUser = (match[1] ?? "").toLowerCase();
      const col = match.index + 1;
      if (capturedUser.length > 0) {
        if (nonGenericHostUserLower !== null && capturedUser === nonGenericHostUserLower) {
          addViolation(violations, "oss-hygiene", relPath, "Unanonymized live host home path detected.", { line: i + 1, column: col });
        } else if (checkGenericHomePaths && !GENERIC_DOC_USERNAMES.has(capturedUser)) {
          addViolation(violations, "oss-hygiene", relPath, "Unanonymized home path detected.", { line: i + 1, column: col });
        }
      }
      match = regex.exec(lineText);
    }
  }
}

export function runFitnessCheck(rootDirArg?: string): FitnessReport {
  const rootDir = path.resolve(rootDirArg ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."));
  const violations: FitnessViolation[] = [];

  const srcScan = scanDirectoryFiles(rootDir, "src", [".ts"], true);
  const testScan = scanDirectoryFiles(rootDir, "tests", [".ts"], true);
  const scriptScan = scanDirectoryFiles(rootDir, "scripts", [".ts"], true);
  const docsScan = scanDirectoryFiles(rootDir, "docs", [".md"], false);
  const pluginScan = scanDirectoryFiles(rootDir, "plugin", [".json", ".md"], false);
  const rootDocs = ROOT_DOC_FILES.filter((d) => existsSync(path.join(rootDir, d)));
  const allDocFiles = [...docsScan.files, ...pluginScan.files, ...rootDocs].sort((a, b) => a.localeCompare(b));

  for (const dirtyPath of [...srcScan.dirtyroomPaths, ...testScan.dirtyroomPaths, ...scriptScan.dirtyroomPaths]) {
    addViolation(violations, "oss-hygiene", dirtyPath, "Quarantined .dirtyroom/ path must not exist.");
  }

  const hostUser = detectHostUsername();
  const nonGenericHostUserLower =
    hostUser !== null && !GENERIC_DOC_USERNAMES.has(hostUser.toLowerCase()) ? hostUser.toLowerCase() : null;

  const srcFileSet = new Set(srcScan.files);
  const importGraph = new Map<string, readonly string[]>();
  let importEdgeCount = 0;
  let maxSrcFileLines = 0;
  let maxSrcFilePath: string | null = null;

  for (const relPath of srcScan.files) {
    const content = readFileSync(path.join(rootDir, relPath), "utf8");
    const lineCount = countLines(content);
    if (lineCount > maxSrcFileLines) {
      maxSrcFileLines = lineCount;
      maxSrcFilePath = relPath;
    }
    if (lineCount > DEFAULT_MAX_SRC_LINES) {
      addViolation(violations, "file-size-ceiling", relPath, `File has ${lineCount} lines (ceiling ${DEFAULT_MAX_SRC_LINES}).`);
    }
    const specs = analyzeTypeScriptFile(relPath, content, true, violations);
    const callerRank = getSrcLayerRank(relPath);
    const edgeSet = new Set<string>();
    for (const item of specs) {
      const resolved = resolveRelativeSrcImport(relPath, item.specifier, srcFileSet);
      if (resolved.outsideSrc) {
        addViolation(violations, "layer-boundary", relPath, `src/ must not import "${resolved.normalizedTarget}".`, item);
      }
      if (resolved.resolvedSrcFile !== null) {
        edgeSet.add(resolved.resolvedSrcFile);
        const calleeRank = getSrcLayerRank(resolved.resolvedSrcFile);
        if (calleeRank > callerRank) {
          addViolation(
            violations,
            "layer-boundary",
            relPath,
            `Layer violation: ${relPath} (L${callerRank}) must not import ${resolved.resolvedSrcFile} (L${calleeRank}).`,
            item,
          );
        }
      }
    }
    const sorted = [...edgeSet].sort((a, b) => a.localeCompare(b));
    importGraph.set(relPath, sorted);
    importEdgeCount += sorted.length;
    checkOssHygieneContent(relPath, content, nonGenericHostUserLower, violations, true);
  }

  detectImportCycles(importGraph, violations);

  for (const relPath of testScan.files) {
    const content = readFileSync(path.join(rootDir, relPath), "utf8");
    analyzeTypeScriptFile(relPath, content, false, violations);
    if (nonGenericHostUserLower !== null) {
      checkOssHygieneContent(relPath, content, nonGenericHostUserLower, violations, false);
    }
  }

  for (const relPath of scriptScan.files) {
    const content = readFileSync(path.join(rootDir, relPath), "utf8");
    const lineCount = countLines(content);
    if (lineCount > DEFAULT_MAX_SCRIPT_LINES) {
      addViolation(violations, "file-size-ceiling", relPath, `Script has ${lineCount} lines (ceiling ${DEFAULT_MAX_SCRIPT_LINES}).`);
    }
    analyzeTypeScriptFile(relPath, content, false, violations);
    checkOssHygieneContent(relPath, content, nonGenericHostUserLower, violations, true);
  }

  for (const relPath of allDocFiles) {
    checkOssHygieneContent(relPath, readFileSync(path.join(rootDir, relPath), "utf8"), nonGenericHostUserLower, violations, true);
  }

  checkZeroRuntimeDeps(rootDir, violations);

  return {
    ok: violations.length === 0,
    rootDir,
    summary: {
      srcFilesChecked: srcScan.files.length,
      testFilesChecked: testScan.files.length,
      scriptFilesChecked: scriptScan.files.length,
      docFilesChecked: allDocFiles.length,
      totalFilesChecked: srcScan.files.length + testScan.files.length + scriptScan.files.length + allDocFiles.length,
      importEdgeCount,
      maxSrcFileLines,
      maxSrcFilePath,
      violationCount: violations.length,
    },
    violations,
  };
}

if (import.meta.main) {
  const jsonFlag = process.argv.includes("--json");
  const report = runFitnessCheck();
  if (jsonFlag) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const s = report.summary;
    process.stdout.write(
      [
        `Architectural Fitness Gate: ${report.ok ? "PASS" : "FAIL"}`,
        `  Files checked : ${s.totalFilesChecked} (src=${s.srcFilesChecked}, tests=${s.testFilesChecked}, scripts=${s.scriptFilesChecked}, docs=${s.docFilesChecked})`,
        `  Import edges  : ${s.importEdgeCount} (DAG ${report.violations.some((v) => v.rule === "import-cycle") ? "CYCLE" : "acyclic"})`,
        `  Max src LOC   : ${s.maxSrcFileLines}/${DEFAULT_MAX_SRC_LINES}${s.maxSrcFilePath ? ` (${s.maxSrcFilePath})` : ""}`,
        `  Violations    : ${s.violationCount}`,
        ...report.violations.map((v) => `  - ${v.file}${v.line !== null ? `:${v.line}` : ""} [${v.rule}] ${v.message}`),
      ].join("\n") + "\n",
    );
  }
  process.exit(report.ok ? 0 : 1);
}
