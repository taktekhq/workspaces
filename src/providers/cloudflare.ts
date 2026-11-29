import type { WorkspaceEnv, WorkspaceProvider } from "../core/types";

const PROTECTED_RECORD_TYPES = new Set(["NS", "DS", "CAA"]);
const PROTECTED_NAME_FRAGMENTS = ["_dmarc", "_domainkey"];

async function cfApi(env: WorkspaceEnv, path: string, init: RequestInit = {}): Promise<unknown> {
  if (!env.CLOUDFLARE_API_TOKEN) throw new Error("CLOUDFLARE_API_TOKEN is not configured");
  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${env.CLOUDFLARE_API_TOKEN}`);
  headers.set("User-Agent", "taktek-workspaces/1.0");
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const r = await fetch(`https://api.cloudflare.com/client/v4${path}`, { ...init, headers });
  if (!r.ok) throw new Error(`Cloudflare API HTTP ${r.status}`);
  return r.json();
}

function isAllowedZone(env: WorkspaceEnv, zoneId: string): boolean {
  const allow = (env.CLOUDFLARE_ALLOWED_ZONES || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return allow.includes(zoneId.trim().toLowerCase());
}

export const cloudflareProvider: WorkspaceProvider = {
  id: "cloudflare",
  name: "Cloudflare",
  description: "Read zones, DNS records, and Workers; upsert DNS records (Tier-3 approve, zone-allowlisted).",
  isConfigured: (env) => Boolean(env.CLOUDFLARE_API_TOKEN),
  actions: [
    {
      id: "cloudflare.list_zones",
      provider: "cloudflare",
      tier: "read",
      description: "List Cloudflare DNS zones.",
      tags: ["dns", "domains", "zones", "cloudflare"],
      params: { name: { type: "string", description: "Optional exact domain filter" } },
      example: { name: "example.com" },
      run: async (args, { env }) => {
        const qs = args.name ? `&name=${encodeURIComponent(String(args.name))}` : "";
        const data = (await cfApi(env, `/zones?per_page=50${qs}`)) as {
          result: Array<{ id: string; name: string; status: string }>;
        };
        return data.result.map((z) => ({ id: z.id, name: z.name, status: z.status }));
      },
    },
    {
      id: "cloudflare.list_dns",
      provider: "cloudflare",
      tier: "read",
      description: "List DNS records in a Cloudflare zone.",
      tags: ["dns", "records", "cname", "a", "cloudflare"],
      params: { zone_id: { type: "string", required: true, description: "Cloudflare zone ID" } },
      example: { zone_id: "0123456789abcdef" },
      run: async (args, { env }) => {
        const zid = String(args.zone_id || "").trim();
        const data = (await cfApi(env, `/zones/${encodeURIComponent(zid)}/dns_records?per_page=50`)) as {
          result: Array<{ id: string; type: string; name: string; content: string; proxied: boolean }>;
        };
        return data.result.map((r) => ({ id: r.id, type: r.type, name: r.name, content: r.content, proxied: r.proxied }));
      },
    },
    {
      id: "cloudflare.list_workers",
      provider: "cloudflare",
      tier: "read",
      description: "List deployed Cloudflare Workers scripts on the configured account.",
      tags: ["workers", "deploy", "edge", "cloudflare"],
      params: {},
      example: {},
      run: async (_args, { env }) => {
        if (!env.CLOUDFLARE_ACCOUNT_ID) throw new Error("CLOUDFLARE_ACCOUNT_ID is not configured");
        const data = (await cfApi(env, `/accounts/${encodeURIComponent(env.CLOUDFLARE_ACCOUNT_ID)}/workers/scripts`)) as {
          result: Array<{ id: string; modified_on?: string }>;
        };
        return data.result.map((w) => ({ name: w.id, modified_on: w.modified_on }));
      },
    },
    {
      id: "cloudflare.upsert_dns",
      provider: "cloudflare",
      tier: "approve",
      description: "Create a DNS record in an allowlisted zone (Tier-3 approve; blocks NS/DS/CAA/DMARC/DKIM).",
      tags: ["dns", "edit", "create", "cloudflare"],
      params: {
        zone_id: { type: "string", required: true, description: "Zone ID (must be in CLOUDFLARE_ALLOWED_ZONES)" },
        type: { type: "string", required: true, description: "Record type (A, AAAA, CNAME, TXT)" },
        name: { type: "string", required: true, description: "Subdomain name (not apex @)" },
        content: { type: "string", required: true, description: "Record target value" },
        proxied: { type: "boolean", description: "Cloudflare proxy toggle (default false)" },
      },
      example: { zone_id: "0123", type: "CNAME", name: "app.example.com", content: "target.example.net", proxied: true },
      run: async (args, { env }) => {
        const zid = String(args.zone_id || "").trim();
        if (!isAllowedZone(env, zid)) {
          throw new Error("Zone is not in CLOUDFLARE_ALLOWED_ZONES; DNS write refused");
        }
        const rtype = String(args.type || "").toUpperCase();
        const rname = String(args.name || "").trim().toLowerCase();
        if (PROTECTED_RECORD_TYPES.has(rtype) || rname === "@" || PROTECTED_NAME_FRAGMENTS.some((f) => rname.includes(f))) {
          throw new Error(`Protected DNS record type or name refused: ${rtype} ${rname}`);
        }
        const res = (await cfApi(env, `/zones/${encodeURIComponent(zid)}/dns_records`, {
          method: "POST",
          body: JSON.stringify({ type: rtype, name: rname, content: String(args.content || ""), proxied: args.proxied === true }),
        })) as { result?: { id: string; name: string; type: string; content: string } };
        return res.result || res;
      },
    },
  ],
};
