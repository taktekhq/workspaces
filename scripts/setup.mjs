#!/usr/bin/env node
/**
 * 2-minute bootstrap for @taktekhq/workspaces (Stage 1: cli_only Direct Bearer mode).
 * Copies wrangler.example.jsonc -> wrangler.jsonc, creates R2 + KV, mints 256-bit tokens, deploys, and prints configs.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { execSync, spawnSync } from "node:child_process";

function sh(cmd) {
  return execSync(cmd, { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }).trim();
}

function secretPut(name, val) {
  const r = spawnSync("npx", ["wrangler", "secret", "put", name], { input: val, encoding: "utf8", stdio: ["pipe", "inherit", "inherit"] });
  if (r.status !== 0) throw new Error(`wrangler secret put ${name} failed`);
}

if (!fs.existsSync("wrangler.jsonc")) {
  fs.copyFileSync("wrangler.example.jsonc", "wrangler.jsonc");
  console.log("Created wrangler.jsonc from wrangler.example.jsonc");
}

console.log("1. Creating R2 bucket my-agent-workspace (ignore if exists)...");
try { sh("npx wrangler r2 bucket create my-agent-workspace"); } catch {}

console.log("2. Creating KV namespace WORKSPACE_KV...");
let kvOut = "";
try {
  kvOut = sh("npx wrangler kv namespace create WORKSPACE_KV");
  const m = kvOut.match(/id\s*=\s*"([a-f0-9]+)"/i) || kvOut.match(/"id":\s*"([a-f0-9]+)"/i);
  if (m) {
    const cfg = fs.readFileSync("wrangler.jsonc", "utf8").replace("<KV_NAMESPACE_ID>", m[1]);
    fs.writeFileSync("wrangler.jsonc", cfg);
    console.log("Updated wrangler.jsonc with KV namespace ID:", m[1]);
  }
} catch (e) {
  console.log("KV create skipped or already configured; edit wrangler.jsonc if <KV_NAMESPACE_ID> remains.");
}

const directToken = crypto.randomBytes(32).toString("hex");
const adminToken = crypto.randomBytes(32).toString("hex");

console.log("3. Deploying Worker...");
const deployOut = sh("npx wrangler deploy");
const urlMatch = deployOut.match(/https:\/\/[^\s]+/);
const baseUrl = urlMatch ? urlMatch[0].replace(/\/+$/, "") : "https://my-agent-workspace.<subdomain>.workers.dev";
fs.writeFileSync(
  ".env.local",
  `WORKSPACE_URL=${baseUrl}\nWORKSPACE_DIRECT_TOKEN=${directToken}\nWORKSPACE_ADMIN_TOKEN=${adminToken}\n`,
  { mode: 0o600 },
);

console.log("4. Setting Worker secrets...");
secretPut("WORKSPACE_DIRECT_TOKEN", directToken);
secretPut("WORKSPACE_ADMIN_TOKEN", adminToken);

console.log("\nDone! Saved tokens to .env.local (mode 0600, gitignored).");
console.log("MCP Endpoint:", `${baseUrl}/mcp`);
console.log("Test live:\n  curl -sS -X POST " + baseUrl + "/mcp -H 'Authorization: Bearer " + directToken + "' -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'");
