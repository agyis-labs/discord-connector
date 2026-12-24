// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Arafat Zahan (@kuasha420)
// Corporate Stewardship & Infrastructure: Purrfect Software Limited (PSL)
// Governed by: ICARO-42/b Ordinance (Company-Supported Personal IP Framework)

import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLUGIN_DIR = path.join(ROOT, "plugin");

const AGENT_PLUGIN_ALLOWED_TOP_KEYS = new Set([
  "$schema",
  "name",
  "version",
  "description",
  "author",
  "homepage",
  "repository",
  "license",
  "keywords",
  "extensions",
]);

const AGENT_PLUGIN_NAME_RE = /^(?!.*(?:--|\.\.))[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/;
const AGENT_MCP_STDIO_KEYS = new Set(["type", "command", "args", "env", "cwd"]);

describe("Agent Plugins 1.0.0 + Antigravity dual-compatibility contract", () => {
  test("plugin/plugin.json strictly matches agent-plugins.org 1.0.0 schema", () => {
    const raw = JSON.parse(readFileSync(path.join(PLUGIN_DIR, "plugin.json"), "utf8")) as Record<
      string,
      unknown
    >;

    expect(raw["$schema"]).toBe("https://agent-plugins.org/schemas/1.0.0/plugin.schema.json");
    expect(typeof raw["name"]).toBe("string");
    expect(AGENT_PLUGIN_NAME_RE.test(String(raw["name"]))).toBe(true);
    expect(typeof raw["repository"]).toBe("string");

    for (const key of Object.keys(raw)) {
      expect(AGENT_PLUGIN_ALLOWED_TOP_KEYS.has(key)).toBe(true);
    }
  });

  test("plugin/mcp.json strictly matches agent-plugins.org 1.0.0 mcp.schema.json with zero inline secrets", () => {
    const raw = JSON.parse(readFileSync(path.join(PLUGIN_DIR, "mcp.json"), "utf8")) as Record<
      string,
      unknown
    >;
    expect(raw["$schema"]).toBe("https://agent-plugins.org/schemas/1.0.0/mcp.schema.json");
    expect(Object.keys(raw).sort()).toEqual(["$schema", "mcpServers"]);

    const servers = raw["mcpServers"] as Record<string, Record<string, unknown>>;
    const discord = servers["discord"];
    expect(discord).toBeDefined();
    if (discord !== undefined) {
      for (const k of Object.keys(discord)) {
        expect(AGENT_MCP_STDIO_KEYS.has(k)).toBe(true);
      }
      expect(discord["type"]).toBe("stdio");
      expect(discord["command"]).toBe("node");
      const env = (discord["env"] ?? {}) as Record<string, string>;
      expect(Object.keys(env)).not.toContain("PLUGIN_ROOT");
      expect(Object.keys(env)).not.toContain("PLUGIN_DATA");
      expect(Object.keys(env)).not.toContain("DISCORD_BOT_TOKEN");
    }
  });

  test("plugin/mcp_config.json fallback and bundled skill + reference exist", () => {
    expect(existsSync(path.join(PLUGIN_DIR, "mcp_config.json"))).toBe(true);
    expect(existsSync(path.join(PLUGIN_DIR, "skills", "discord-connector", "SKILL.md"))).toBe(true);
    expect(
      existsSync(path.join(PLUGIN_DIR, "skills", "discord-connector", "references", "mcp-tools.md")),
    ).toBe(true);
  });
});
