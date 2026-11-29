#!/usr/bin/env node
/** CLI approval helper for Stage-1 cli_only mode using WORKSPACE_ADMIN_TOKEN from .env.local. */
import fs from "node:fs";

const [id, action = "approve"] = process.argv.slice(2);
if (!id || (action !== "approve" && action !== "reject")) {
  console.error("Usage: npm run approve <approval_id> [approve|reject]");
  process.exit(1);
}

const envMap = {};
if (fs.existsSync(".env.local")) {
  for (const raw of fs.readFileSync(".env.local", "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const idx = line.indexOf("=");
    if (idx <= 0) continue;
    envMap[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
}

const token = process.env.WORKSPACE_ADMIN_TOKEN || envMap.WORKSPACE_ADMIN_TOKEN;
const url = process.env.WORKSPACE_URL || envMap.WORKSPACE_URL;
if (!token || !url) {
  console.error("Set WORKSPACE_URL and WORKSPACE_ADMIN_TOKEN in .env.local or environment.");
  process.exit(1);
}

const r = await fetch(`${url.replace(/\/+$/, "")}/api/approvals/${encodeURIComponent(id)}/decide`, {
  method: "POST",
  headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
  body: JSON.stringify({ decision: action }),
});
const text = await r.text();
console.log(r.status, text);
if (!r.ok) process.exit(1);
try {
  const parsed = JSON.parse(text);
  if (parsed?.record?.status === "failed") process.exit(1);
} catch {}
