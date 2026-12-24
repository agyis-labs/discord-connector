#!/usr/bin/env bun
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const entry = path.join(rootDir, "src", "cli.ts");
const outDir = path.join(rootDir, "plugin", "dist");
const outFile = path.join(outDir, "cli.mjs");

const result = await Bun.build({
  entrypoints: [entry],
  outdir: outDir,
  naming: "cli.mjs",
  target: "node",
  format: "esm",
});

if (!result.success) {
  for (const log of result.logs) {
    process.stderr.write(`${log.message}\n`);
  }
  process.exit(1);
}

const raw = readFileSync(outFile, "utf8");
const normalized = raw.replace(/^#!.*\r?\n/, "#!/usr/bin/env node\n");
writeFileSync(outFile, normalized, "utf8");
if (process.platform !== "win32") {
  chmodSync(outFile, 0o755);
}
process.stdout.write(`Built portable Node+Bun plugin bundle: plugin/dist/cli.mjs (${Buffer.byteLength(normalized, "utf8")} bytes)\n`);
