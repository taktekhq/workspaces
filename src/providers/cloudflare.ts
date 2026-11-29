import type { WorkspaceEnv, WorkspaceProvider } from "../core/types";

const ALLOWED_DNS_TYPES = new Set(["A", "AAAA", "CNAME", "TXT"]);
const ZONE_ID_RE = /^[a-f0-9]{32}$/i;
const PROTECTED_NAME_FRAGMENTS = ["_dmarc", "_domainkey", "_acme-challenge", "_mta-sts", "_smtp._tls", "_cf-custom-hostname"];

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

function validateDnsArgs(args: Record<string, unknown>, env: WorkspaceEnv): { zid: string; rtype: string; rname: string; content: string } {
  const zid = String(args.zone_id || "").trim();
  if (!ZONE_ID_RE.test(zid)) throw new Error("zone_id must be a 32-character hex Cloudflare zone ID");
  if (!isAllowedZone(env, zid)) {
    throw new Error("Zone is not in CLOUDFLARE_ALLOWED_ZONES; DNS write refused");
  }
  const rtype = String(args.type || "").trim().toUpperCase();
  if (!ALLOWED_DNS_TYPES.has(rtype)) {
    throw new Error(`DNS record type must be one of A, AAAA, CNAME, TXT (got ${rtype})`);
  }
  const rname = String(args.name || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!rname || rname === "@" || rname.includes("*") || !/^[a-z0-9._-]+$/.test(rname)) {
    throw new Error(`Invalid or protected DNS name refused: ${rname}`);
  }
  if (PROTECTED_NAME_FRAGMENTS.some((f) => rname.includes(f))) {
    throw new Error(`Protected DNS name refused: ${rname}`);
  }
  const content = String(args.content || "").trim();
  if (!content) throw new Error("DNS record content is required");
  if (rtype === "TXT" && /v=spf1/i.test(content)) {
    throw new Error("Modifying SPF TXT records is refused");
  }
  return { zid, rtype, rname, content };
}

export const cloudflareProvider: WorkspaceProvider = {
  id: "cloudflare",
  name: "Cloudflare",
  description: "Read zones, DNS records, and Workers; upsert allowlisted subdomain DNS records (Tier-3 approve).",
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
      params: { zone_id: { type: "string", required: true, description: "32-char hex Cloudflare zone ID" } },
      example: { zone_id: "0123456789abcdef0123456789abcdef" },
      run: async (args, { env }) => {
        const zid = String(args.zone_id || "").trim();
        if (!ZONE_ID_RE.test(zid)) throw new Error("zone_id must be a 32-character hex ID");
        const data = (await cfApi(env, `/zones/${zid}/dns_records?per_page=50`)) as {
          result: Array<{ id: string; type: string; name: string; content: string; proxied: boolean }>;
        };
        return data.result.map((r) => ({ id: r.id, type: r.type, name: r.name, content: r.content, proxied: r.proxied }));
      },
    },
    {
      id: "cloudflare.list_workers",
      provider: "cloudflare",
      tier: "read",
      description: "List deployed Cloudflare Workers scripts on the configured account (requires CLOUDFLARE_ACCOUNT_ID).",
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
      description: "Create or update a subdomain DNS record (A/AAAA/CNAME/TXT only) in an allowlisted zone (Tier-3 approve).",
      tags: ["dns", "edit", "create", "upsert", "cloudflare"],
      params: {
        zone_id: { type: "string", required: true, description: "32-char hex zone ID (must be in CLOUDFLARE_ALLOWED_ZONES)" },
        type: { type: "string", required: true, description: "Record type (A, AAAA, CNAME, TXT)" },
        name: { type: "string", required: true, description: "Subdomain name (not apex or wildcard)" },
        content: { type: "string", required: true, description: "Record target value" },
        proxied: { type: "boolean", description: "Cloudflare proxy toggle (default false)" },
      },
      example: { zone_id: "0123456789abcdef0123456789abcdef", type: "CNAME", name: "app.example.com", content: "target.example.net", proxied: true },
      validate: (args, env) => {
        validateDnsArgs(args, env);
      },
      run: async (args, { env }) => {
        const { zid, rtype, rname, content } = validateDnsArgs(args, env);
        const zoneInfo = (await cfApi(env, `/zones/${zid}`)) as { result?: { name?: string } };
        const zoneName = (zoneInfo.result?.name || "").toLowerCase().replace(/\.+$/, "");
        if (!zoneName || rname === zoneName || (rname.includes(".") && !rname.endsWith(`.${zoneName}`))) {
          throw new Error(`Apex or out-of-zone DNS name refused: ${rname} (zone ${zoneName})`);
        }
        const fqdn = rname.endsWith(`.${zoneName}`) ? rname : `${rname}.${zoneName}`;
        const existing = (await cfApi(
          env,
          `/zones/${zid}/dns_records?type=${encodeURIComponent(rtype)}&name=${encodeURIComponent(fqdn)}`,
        )) as { result?: Array<{ id: string }> };
        const matchId = existing.result?.[0]?.id;
        const payload = JSON.stringify({ type: rtype, name: fqdn, content, proxied: args.proxied === true });
        const res = (await cfApi(env, matchId ? `/zones/${zid}/dns_records/${matchId}` : `/zones/${zid}/dns_records`, {
          method: matchId ? "PUT" : "POST",
          body: payload,
        })) as { result?: { id: string; name: string; type: string; content: string } };
        return { updated: Boolean(matchId), record: res.result || res };
      },
    },
  ],
};
