#!/usr/bin/env node
/**
 * 2-minute bootstrap for @taktekhq/workspaces (Stage 1: cli_only Direct Bearer mode).
 * Copies wrangler.example.jsonc -> wrangler.jsonc, creates R2 + KV, mints 256-bit tokens (reusing existing .env.local unless --rotate), deploys, and prints test instructions.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { execSync, spawnSync } from "node:child_process";

const rotate = process.argv.includes("--rotate");

function sh(cmd) {
  return execSync(cmd, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }).trim();
}

function secretPut(name, val) {
  const r = spawnSync("npx", ["wrangler", "secret", "put", name], { input: val, encoding: "utf8", stdio: ["pipe", "inherit", "inherit"] });
  if (r.status !== 0) throw new Error(`wrangler secret put ${name} failed`);
}

function parseEnvFile(path) {
  if (!fs.existsSync(path)) return {};
  const out = {};
  for (const raw of fs.readFileSync(path, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const idx = line.indexOf("=");
    if (idx <= 0) continue;
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

if (!fs.existsSync("wrangler.jsonc")) {
  fs.copyFileSync("wrangler.example.jsonc", "wrangler.jsonc");
  console.log("Created wrangler.jsonc from wrangler.example.jsonc");
}

console.log("1. Creating R2 bucket my-agent-workspace (ignore if exists)...");
try { sh("npx wrangler r2 bucket create my-agent-workspace"); } catch {}

if (fs.readFileSync("wrangler.jsonc", "utf8").includes("<KV_NAMESPACE_ID>")) {
  console.log("2. Creating KV namespace WORKSPACE_KV...");
  try {
    const kvOut = sh("npx wrangler kv namespace create WORKSPACE_KV");
    const m = kvOut.match(/id\s*=\s*"([a-f0-9]+)"/i) || kvOut.match(/"id":\s*"([a-f0-9]+)"/i);
    if (m) {
      const cfg = fs.readFileSync("wrangler.jsonc", "utf8").replace("<KV_NAMESPACE_ID>", m[1]);
      fs.writeFileSync("wrangler.jsonc", cfg);
      console.log("Updated wrangler.jsonc with KV namespace ID:", m[1]);
    }
  } catch {}
}

if (fs.readFileSync("wrangler.jsonc", "utf8").includes("<KV_NAMESPACE_ID>")) {
  console.error("ERROR: <KV_NAMESPACE_ID> is still in wrangler.jsonc. Create a KV namespace and replace it before deploying.");
  process.exit(1);
}

const existing = rotate ? {} : parseEnvFile(".env.local");
const directToken = existing.WORKSPACE_DIRECT_TOKEN || crypto.randomBytes(32).toString("hex");
const adminToken = existing.WORKSPACE_ADMIN_TOKEN || crypto.randomBytes(32).toString("hex");
const signingKey = existing.OAUTH_SIGNING_KEY || crypto.randomBytes(32).toString("hex");

console.log("3. Deploying Worker...");
const deployOut = sh("npx wrangler deploy");
const urlMatch = deployOut.match(/https:\/\/[^\s]+\.workers\.dev/i);
const baseUrl = urlMatch ? urlMatch[0].replace(/\/+$/, "") : existing.WORKSPACE_URL || "";
if (!baseUrl) {
  console.error("Could not detect deployed workers.dev URL from wrangler output; set WORKSPACE_URL manually in .env.local.");
}

fs.writeFileSync(
  ".env.local",
  `WORKSPACE_URL=${baseUrl}\nWORKSPACE_DIRECT_TOKEN=${directToken}\nWORKSPACE_ADMIN_TOKEN=${adminToken}\nOAUTH_SIGNING_KEY=${signingKey}\n`,
  { mode: 0o600 },
);

console.log("4. Setting Worker secrets...");
secretPut("WORKSPACE_DIRECT_TOKEN", directToken);
secretPut("WORKSPACE_ADMIN_TOKEN", adminToken);
secretPut("OAUTH_SIGNING_KEY", signingKey);

console.log("\nDone! Saved tokens to .env.local (mode 0600, gitignored).");
if (baseUrl) {
  console.log("MCP Endpoint:", `${baseUrl}/mcp`);
  console.log("Test live:\n  set -a && source .env.local && set +a\n  curl -sS -X POST \"$WORKSPACE_URL/mcp\" -H \"Authorization: Bearer $WORKSPACE_DIRECT_TOKEN\" -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'");
}
