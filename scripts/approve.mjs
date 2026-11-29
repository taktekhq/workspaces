#!/usr/bin/env node
/** CLI approval helper for Stage-1 cli_only mode using WORKSPACE_ADMIN_TOKEN from .env.local. */
import fs from "node:fs";

const [id, action = "approve"] = process.argv.slice(2);
if (!id) {
  console.error("Usage: npm run approve <approval_id> [approve|reject]");
  process.exit(1);
}
const envText = fs.existsSync(".env.local") ? fs.readFileSync(".env.local", "utf8") : "";
const envMap = Object.fromEntries(envText.split("\n").filter((l) => l.includes("=")).map((l) => l.split("=", 2)));
const token = process.env.WORKSPACE_ADMIN_TOKEN || envMap.WORKSPACE_ADMIN_TOKEN;
const url = process.env.WORKSPACE_URL || envMap.WORKSPACE_URL;
if (!token || !url) {
  console.error("Set WORKSPACE_URL and WORKSPACE_ADMIN_TOKEN in .env.local or environment.");
  process.exit(1);
}

const r = await fetch(`${url.replace(/\/+$/, "")}/api/approvals/${encodeURIComponent(id)}/decide`, {
  method: "POST",
  headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
  body: JSON.stringify({ decision: action === "reject" ? "reject" : "approve" }),
});
console.log(r.status, await r.text());
