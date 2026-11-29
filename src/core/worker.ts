import { verifyAccessJwt } from "./access";
import { createPendingApproval, handleApprovePage, handleCliApprovalApi, writeAudit } from "./approvals";
import {
  constantTimeEquals,
  escapeHtml,
  getCookie,
  isAllowedRedirectUri,
  isLocalOnlyMarkdown,
  isSafePublicHttpsUrl,
  randomToken,
  sanitizeWorkspacePath,
  scrubSecrets,
  sha256Base64Url,
  sha256Hex,
  signStatelessClientId,
  verifyStatelessClientId,
} from "./security";
import type { ActionDef, WorkspaceConfig, WorkspaceEnv } from "./types";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface StoredAuthCode {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  resource: string;
  scope: string;
  email: string;
}

const OAUTH_CSRF_COOKIE = "ws_oauth_csrf";
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const DEFAULT_ALLOWED_ORIGINS = [
  "https://grok.com",
  "https://x.com",
  "https://claude.ai",
  "https://chatgpt.com",
  "https://chat.openai.com",
];

function jsonResp(data: unknown, status = 200, extra?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra },
  });
}

function getSigningSecret(env: WorkspaceEnv): string {
  return env.OAUTH_SIGNING_KEY || "";
}

function formatActionSchema(a: ActionDef) {
  return {
    id: a.id,
    provider: a.provider,
    tier: a.tier,
    description: a.description,
    params: a.params,
    example: a.example || {},
  };
}

function fuzzySearchActions(actions: ActionDef[], query: string, providerFilter?: string): ActionDef[] {
  const q = query.trim().toLowerCase();
  const terms = q.split(/\s+/).filter(Boolean);
  const scored = actions
    .filter((a) => !providerFilter || a.provider === providerFilter.toLowerCase())
    .map((a) => {
      if (terms.length === 0) return { a, score: 1 };
      const hay = `${a.id} ${a.provider} ${a.description} ${(a.tags || []).join(" ")}`.toLowerCase();
      let score = 0;
      for (const t of terms) {
        if (a.id.toLowerCase() === t) score += 10;
        else if (a.id.toLowerCase().includes(t)) score += 5;
        if (hay.includes(t)) score += 2;
      }
      return { a, score };
    })
    .filter((x) => x.score > 0)
    .sort((x, y) => y.score - x.score);
  return scored.slice(0, 8).map((x) => x.a);
}

export function createWorkspaceWorker(config: WorkspaceConfig): ExportedHandler<WorkspaceEnv> {
  const allowedOriginSet = new Set([...DEFAULT_ALLOWED_ORIGINS, ...(config.allowedOrigins || [])]);
  const serverName = config.serverName || "agent-workspace";
  const serverVersion = config.serverVersion || "1.0.1";

  function isOriginAllowed(origin: string | null, issuer: string): boolean {
    if (!origin) return true;
    if (origin === issuer || allowedOriginSet.has(origin)) return true;
    try {
      const u = new URL(origin);
      return u.hostname === "localhost" || u.hostname === "127.0.0.1";
    } catch {
      return false;
    }
  }

  function corsHeaders(req: Request, issuer: string, publicDiscovery = false): Record<string, string> {
    const origin = req.headers.get("Origin");
    const h: Record<string, string> = {
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
      "Access-Control-Expose-Headers": "WWW-Authenticate, MCP-Protocol-Version",
      "Access-Control-Max-Age": "86400",
      Vary: "Origin",
    };
    if (publicDiscovery) {
      h["Access-Control-Allow-Origin"] = "*";
    } else if (origin && isOriginAllowed(origin, issuer)) {
      h["Access-Control-Allow-Origin"] = origin;
    }
    return h;
  }

  function getActiveActions(env: WorkspaceEnv): { list: ActionDef[]; byId: Map<string, ActionDef> } {
    const list: ActionDef[] = [];
    const byId = new Map<string, ActionDef>();
    for (const p of config.providers) {
      if (!p.isConfigured(env)) continue;
      for (const a of p.actions) {
        list.push(a);
        byId.set(a.id, a);
      }
    }
    return { list, byId };
  }

  function buildToolsList(env: WorkspaceEnv) {
    const { list } = getActiveActions(env);
    const providerIds = Array.from(new Set(list.map((a) => a.provider)));
    const actionProp: Record<string, unknown> =
      list.length > 0 && list.length <= 40
        ? { type: "string", enum: list.map((a) => a.id), description: "Action ID to execute (call cap_search first if unsure of args)" }
        : { type: "string", description: "Action ID from cap_search (e.g. github.list_repos)" };

    const coreTools = [
      {
        name: "workspace_orient",
        description: "Load workspace instructions, connected providers, compact action index, and available skills.",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      },
      {
        name: "cap_search",
        description: "Search connected workspace actions and return their exact argument schemas and permission tiers.",
        inputSchema: {
          type: "object",
          properties: {
            query: { type: "string", description: "Keywords or intent (e.g. 'github pr', 'stripe payments', 'shared file')" },
            provider:
              providerIds.length > 0
                ? { type: "string", enum: providerIds, description: "Optional provider filter" }
                : { type: "string", description: "Optional provider filter" },
          },
          required: ["query"],
          additionalProperties: false,
        },
      },
      {
        name: "cap_run",
        description: "Execute one workspace action by ID. Call cap_search first for arg schema; Tier-3 actions return a 1-tap approval URL.",
        inputSchema: {
          type: "object",
          properties: {
            action: actionProp,
            args: {
              description: "Arguments object for the action (JSON string also accepted for mobile clients)",
              type: "object",
            },
          },
          required: ["action"],
          additionalProperties: false,
        },
      },
    ];

    const extra = (config.extraTools || []).map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
    }));
    return [...coreTools, ...extra];
  }

  async function listSkills(env: WorkspaceEnv): Promise<Array<{ slug: string; path: string; description: string }>> {
    const listed = await env.WORKSPACE_BUCKET.list({ prefix: "skills/", limit: 100 });
    const out: Array<{ slug: string; path: string; description: string }> = [];
    for (const obj of listed.objects) {
      const m = obj.key.match(/^skills\/([^/]+)\/SKILL\.md$/);
      if (!m) continue;
      out.push({ slug: m[1], path: obj.key, description: `Skill playbook: ${m[1]}` });
    }
    return out;
  }

  async function authorizeMcp(req: Request, env: WorkspaceEnv): Promise<{ ok: true; actor: string } | { ok: false }> {
    const auth = req.headers.get("Authorization") || "";
    const m = auth.match(/^Bearer\s+(.+)$/i);
    if (!m) return { ok: false };
    const token = m[1].trim();
    if (!token) return { ok: false };
    if (env.WORKSPACE_DIRECT_TOKEN && (await constantTimeEquals(token, env.WORKSPACE_DIRECT_TOKEN))) {
      return { ok: true, actor: "direct-bearer" };
    }
    const raw = await env.WORKSPACE_KV.get(`tok:${await sha256Hex(token)}`);
    if (!raw) return { ok: false };
    try {
      const rec = JSON.parse(raw) as { email?: string; client_id?: string };
      return { ok: true, actor: rec.email || rec.client_id || "oauth-client" };
    } catch {
      return { ok: true, actor: "oauth-client" };
    }
  }

  async function handleToolCall(
    name: string,
    rawArgs: Record<string, unknown>,
    env: WorkspaceEnv,
    actor: string,
    issuer: string,
  ): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
    const ok = (text: string) => ({ content: [{ type: "text" as const, text: scrubSecrets(text, env).text.slice(0, 32768) }] });
    const fail = (text: string) => ({ content: [{ type: "text" as const, text: scrubSecrets(text, env).text.slice(0, 8192) }], isError: true });

    const extra = (config.extraTools || []).find((t) => t.name === name);
    if (extra) {
      try {
        const res = await extra.handler(rawArgs, env);
        const scrubbedContent = (res.content || []).map((c) => ({
          type: "text" as const,
          text: scrubSecrets(String(c.text ?? ""), env).text.slice(0, 32768),
        }));
        const summary = scrubbedContent[0]?.text.slice(0, 240) || "ok";
        await writeAudit(env, {
          ts: new Date().toISOString(),
          actor,
          action: name,
          provider: "extension",
          tier: "draft",
          status: res.isError ? "error" : "ok",
          summary,
        }).catch(() => {});
        return { content: scrubbedContent, isError: res.isError };
      } catch (err) {
        const msg = scrubSecrets(err instanceof Error ? err.message : String(err), env).text;
        await writeAudit(env, {
          ts: new Date().toISOString(),
          actor,
          action: name,
          provider: "extension",
          tier: "draft",
          status: "error",
          summary: msg.slice(0, 240),
        }).catch(() => {});
        return fail(`Tool error: ${msg}`);
      }
    }

    const { list, byId } = getActiveActions(env);

    try {
      if (name === "workspace_orient") {
        const actionSummary = list
          .map((a) => {
            const reqKeys = Object.entries(a.params)
              .filter(([, p]) => p.required)
              .map(([k]) => k)
              .join(", ");
            return `- \`${a.id}(${reqKeys})\` [${a.tier}]: ${a.description}`;
          })
          .join("\n");

        if (config.orientLoader) {
          return ok(await config.orientLoader(env, actionSummary));
        }

        const wsObj = await env.WORKSPACE_BUCKET.get("WORKSPACE.md");
        const wsDoc = wsObj ? await wsObj.text() : "# Agent Workspace\n\nNo WORKSPACE.md uploaded yet.";
        const skills = await listSkills(env);
        const skillLines = skills.map((s) => `- \`skill:${s.slug}\` (load via \`cap_run("files.read_skill", {"name":"${s.slug}"})\` or MCP prompt)`).join("\n");
        return ok(
          [
            isLocalOnlyMarkdown(wsDoc) ? "# Agent Workspace" : wsDoc.trim(),
            "",
            "## Connected Capabilities (use cap_search for full schemas, cap_run to execute)",
            actionSummary || "(no providers configured)",
            skills.length > 0 ? "\n## Skills\n" + skillLines : "",
          ]
            .filter(Boolean)
            .join("\n"),
        );
      }

      if (name === "cap_search") {
        const q = typeof rawArgs.query === "string" ? rawArgs.query : "";
        const prov = typeof rawArgs.provider === "string" ? rawArgs.provider : undefined;
        const matches = fuzzySearchActions(list, q, prov);
        if (matches.length === 0) {
          return ok(
            JSON.stringify(
              { matches: [], available_providers: Array.from(new Set(list.map((a) => a.provider))) },
              null,
              2,
            ),
          );
        }
        return ok(JSON.stringify({ matches: matches.map(formatActionSchema) }, null, 2));
      }

      if (name === "cap_run") {
        const actionId = typeof rawArgs.action === "string" ? rawArgs.action.trim() : "";
        const def = byId.get(actionId);
        if (!def) {
          const suggestions = fuzzySearchActions(list, actionId).slice(0, 3).map(formatActionSchema);
          return fail(
            JSON.stringify({ error: `Unknown or unconfigured action: ${actionId}`, suggested_actions: suggestions }, null, 2),
          );
        }

        let parsedArgs: Record<string, unknown> = {};
        if (typeof rawArgs.args === "string") {
          try {
            const p = JSON.parse(rawArgs.args) as unknown;
            if (!p || typeof p !== "object" || Array.isArray(p)) {
              return fail(JSON.stringify({ error: "args JSON string must decode to a plain object", expected: formatActionSchema(def) }, null, 2));
            }
            parsedArgs = p as Record<string, unknown>;
          } catch {
            return fail(JSON.stringify({ error: "args string is not valid JSON", expected: formatActionSchema(def) }, null, 2));
          }
        } else if (rawArgs.args !== undefined && rawArgs.args !== null) {
          if (typeof rawArgs.args !== "object" || Array.isArray(rawArgs.args)) {
            return fail(JSON.stringify({ error: "args must be a plain object", expected: formatActionSchema(def) }, null, 2));
          }
          parsedArgs = rawArgs.args as Record<string, unknown>;
        }
        if (def.normalize) {
          parsedArgs = def.normalize(parsedArgs);
        }

        const missing: string[] = [];
        for (const [k, spec] of Object.entries(def.params)) {
          if (spec.required && (parsedArgs[k] === undefined || parsedArgs[k] === null || parsedArgs[k] === "")) {
            missing.push(k);
          }
        }
        if (missing.length > 0) {
          return fail(
            JSON.stringify(
              { error: "Missing required parameters", missing, expected_schema: def.params, example: def.example || {} },
              null,
              2,
            ),
          );
        }

        if (def.validate) {
          await def.validate(parsedArgs, env);
        }

        const effectiveTier = def.resolveTier ? def.resolveTier(parsedArgs, env) : def.tier;
        if (effectiveTier === "approve") {
          const pending = await createPendingApproval(env, def, parsedArgs, actor);
          await writeAudit(env, {
            ts: pending.created_at,
            actor,
            action: def.id,
            provider: def.provider,
            tier: "approve",
            status: "pending_approval",
            summary: `Queued approval ${pending.id}`,
          });
          const mode = (env.AUTH_MODE || "cli_only").toLowerCase();
          return ok(
            JSON.stringify(
              {
                status: "approval_required",
                approval_id: pending.id,
                action: def.id,
                expires_at: new Date(pending.expires_at * 1000).toISOString(),
                approve_url: mode === "access" ? `${issuer}/approve/${pending.id}` : undefined,
                cli_command: mode !== "access" ? `npm run approve ${pending.id}` : undefined,
                note: "Wait for the human to approve, then check files.approval_status.",
              },
              null,
              2,
            ),
          );
        }

        const out = await def.run(parsedArgs, { env, actor });
        const text = typeof out === "string" ? out : JSON.stringify(out, null, 2);
        await writeAudit(env, {
          ts: new Date().toISOString(),
          actor,
          action: def.id,
          provider: def.provider,
          tier: effectiveTier,
          status: "ok",
          summary: text.slice(0, 240),
        });
        return ok(text);
      }

      return fail(`Unknown tool: ${name}`);
    } catch (err) {
      const msg = scrubSecrets(err instanceof Error ? err.message : String(err), env).text;
      await writeAudit(env, {
        ts: new Date().toISOString(),
        actor,
        action: typeof rawArgs.action === "string" ? rawArgs.action : name,
        provider: "workspace",
        tier: "read",
        status: "error",
        summary: msg.slice(0, 240),
      }).catch(() => {});
      return fail(`Error: ${msg}`);
    }
  }

  const WELL_KNOWN_CIMD: Record<string, { name: string; redirect_uris: string[] }> = {
    "https://claude.ai/oauth/mcp-oauth-client-metadata": {
      name: "Claude",
      redirect_uris: ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"],
    },
    "https://claude.com/oauth/mcp-oauth-client-metadata": {
      name: "Claude",
      redirect_uris: ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"],
    },
  };

  async function resolveClient(env: WorkspaceEnv, clientId: string): Promise<{ name: string; redirect_uris: string[] } | null> {
    const stateless = await verifyStatelessClientId(clientId, getSigningSecret(env));
    if (stateless) return { name: stateless.n.slice(0, 80), redirect_uris: stateless.r };
    if (isSafePublicHttpsUrl(clientId)) {
      try {
        const u = new URL(clientId);
        const r = await fetch(u.toString(), {
          redirect: "error",
          signal: AbortSignal.timeout(3000),
          headers: { Accept: "application/json", "User-Agent": `${serverName}/${serverVersion}` },
        });
        if (r.ok) {
          const rawText = await r.text();
          if (rawText.length <= 16384) {
            const doc = JSON.parse(rawText) as { client_id?: string; client_name?: string; redirect_uris?: unknown };
            if (doc.client_id === clientId && Array.isArray(doc.redirect_uris)) {
              const uris = doc.redirect_uris
                .filter((x): x is string => typeof x === "string" && isAllowedRedirectUri(x, env.OAUTH_ALLOWED_REDIRECT_HOSTS))
                .slice(0, 10);
              if (uris.length > 0) {
                return {
                  name: (typeof doc.client_name === "string" ? doc.client_name : u.hostname).slice(0, 80),
                  redirect_uris: uris,
                };
              }
            }
          }
        } else {
          console.warn("CIMD fetch non-OK", r.status, clientId);
        }
      } catch (err) {
        console.warn("CIMD fetch error", clientId, err instanceof Error ? err.message : String(err));
      }
      const known = WELL_KNOWN_CIMD[clientId];
      if (known) {
        const uris = known.redirect_uris.filter((x) => isAllowedRedirectUri(x, env.OAUTH_ALLOWED_REDIRECT_HOSTS));
        if (uris.length > 0) return { name: known.name, redirect_uris: uris };
      }
    }
    return null;
  }

  return {
    async fetch(req: Request, env: WorkspaceEnv): Promise<Response> {
      const url = new URL(req.url);
      const issuer = (env.ISSUER || url.origin).replace(/\/+$/, "");
      const path = url.pathname;
      const { byId } = getActiveActions(env);

      if (config.extraRoutes) {
        const custom = await config.extraRoutes(req, env, {
          callTool: (n, a, actor = "admin-ui") => handleToolCall(n, a, env, actor, issuer),
          listActiveProviders: () =>
            config.providers.map((p) => ({
              id: p.id,
              name: p.name,
              configured: p.isConfigured(env),
              actions: p.actions.length,
            })),
        });
        if (custom) return custom;
      }

      if (path.startsWith("/approve/")) {
        return handleApprovePage(req, env, path.slice("/approve/".length), byId);
      }
      if (path.startsWith("/api/approvals/") && path.endsWith("/decide")) {
        const id = path.slice("/api/approvals/".length, -"/decide".length);
        return handleCliApprovalApi(req, env, id, byId);
      }

      if (req.method === "OPTIONS") {
        const isPublic = path.startsWith("/.well-known/") || path === "/register" || path === "/token" || path === "/healthz";
        return new Response(null, { status: 204, headers: corsHeaders(req, issuer, isPublic) });
      }
      if (path === "/healthz") {
        return jsonResp({ ok: true }, 200, corsHeaders(req, issuer, true));
      }
      if (path === "/.well-known/oauth-protected-resource" || path === "/.well-known/oauth-protected-resource/mcp") {
        return jsonResp(
          {
            resource: `${issuer}/mcp`,
            authorization_servers: [issuer],
            bearer_methods_supported: ["header"],
            scopes_supported: ["workspace"],
          },
          200,
          corsHeaders(req, issuer, true),
        );
      }
      if (path === "/.well-known/oauth-authorization-server" || path === "/.well-known/openid-configuration") {
        return jsonResp(
          {
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            registration_endpoint: `${issuer}/register`,
            response_types_supported: ["code"],
            grant_types_supported: ["authorization_code", "refresh_token"],
            code_challenge_methods_supported: ["S256"],
            token_endpoint_auth_methods_supported: ["none"],
            scopes_supported: ["workspace"],
            client_id_metadata_document_supported: true,
          },
          200,
          corsHeaders(req, issuer, true),
        );
      }

      if (path === "/register") {
        if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
        const signingSecret = getSigningSecret(env);
        if (!signingSecret) return jsonResp({ error: "server_not_configured" }, 503, corsHeaders(req, issuer, true));
        const raw = await req.text();
        if (raw.length > 4096) return jsonResp({ error: "invalid_client_metadata" }, 413, corsHeaders(req, issuer, true));
        let body: Record<string, unknown>;
        try {
          const parsed = JSON.parse(raw) as unknown;
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            return jsonResp({ error: "invalid_client_metadata" }, 400, corsHeaders(req, issuer, true));
          }
          body = parsed as Record<string, unknown>;
        } catch {
          return jsonResp({ error: "invalid_client_metadata" }, 400, corsHeaders(req, issuer, true));
        }
        if (!Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0 || body.redirect_uris.length > 5) {
          return jsonResp({ error: "invalid_redirect_uri" }, 400, corsHeaders(req, issuer, true));
        }
        const uris: string[] = [];
        for (const u of body.redirect_uris) {
          if (typeof u !== "string" || !isAllowedRedirectUri(u, env.OAUTH_ALLOWED_REDIRECT_HOSTS)) {
            return jsonResp({ error: "invalid_redirect_uri" }, 400, corsHeaders(req, issuer, true));
          }
          uris.push(u);
        }
        const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 80) : "MCP Client";
        const clientId = await signStatelessClientId(
          { n: clientName, r: uris, exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 180 },
          signingSecret,
        );
        return jsonResp(
          {
            client_id: clientId,
            client_name: clientName,
            redirect_uris: uris,
            token_endpoint_auth_method: "none",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
          },
          201,
          corsHeaders(req, issuer, true),
        );
      }

      if (path === "/authorize") {
        const mode = (env.AUTH_MODE || "cli_only").toLowerCase();
        if (mode !== "access" || !env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD || !env.ACCESS_ALLOWED_EMAILS) {
          return new Response(
            "OAuth browser consent is disabled in cli_only mode. Set AUTH_MODE=access with Cloudflare Zero Trust Access to enable mobile OAuth 2.1.",
            { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } },
          );
        }
        const auth = await verifyAccessJwt(req, env.ACCESS_TEAM_DOMAIN, env.ACCESS_AUD, env.ACCESS_ALLOWED_EMAILS);
        if (!auth.ok) return jsonResp({ error: "access_denied" }, 403);

        if (req.method === "GET") {
          const responseType = url.searchParams.get("response_type") || "code";
          const clientId = url.searchParams.get("client_id") || "";
          const redirectUri = url.searchParams.get("redirect_uri") || "";
          const state = url.searchParams.get("state") || "";
          const codeChallenge = url.searchParams.get("code_challenge") || "";
          const method = url.searchParams.get("code_challenge_method") || "S256";
          const resource = (url.searchParams.get("resource") || `${issuer}/mcp`).replace(/\/+$/, "");
          const scope = url.searchParams.get("scope") || "workspace";
          if (
            responseType !== "code" ||
            !clientId ||
            !redirectUri ||
            !PKCE_CHALLENGE_RE.test(codeChallenge) ||
            method !== "S256" ||
            !isAllowedRedirectUri(redirectUri, env.OAUTH_ALLOWED_REDIRECT_HOSTS) ||
            (resource !== `${issuer}/mcp` && resource !== issuer)
          ) {
            return new Response("Invalid OAuth 2.1 PKCE (S256) request.", { status: 400 });
          }
          const client = await resolveClient(env, clientId);
          if (!client || !client.redirect_uris.includes(redirectUri)) {
            return new Response("Unknown client_id or mismatched redirect_uri.", { status: 400 });
          }
          const csrf = randomToken(24);
          await env.WORKSPACE_BUCKET.put(
            `_sys/oauth_csrf/${await sha256Hex(csrf)}`,
            JSON.stringify({
              client_id: clientId,
              redirect_uri: redirectUri,
              code_challenge: codeChallenge,
              state,
              resource,
              scope,
              email: auth.email,
              exp: Math.floor(Date.now() / 1000) + 300,
            }),
          );
          const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Approve Access</title>
<style>body{font-family:ui-monospace,Menlo,monospace;max-width:440px;margin:56px auto;padding:0 16px;background:#0d0d0e;color:#f4f2ee;line-height:1.5}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:24px}
button{width:100%;padding:13px;margin-top:14px;border:0;border-radius:8px;background:#2be38c;color:#0d0d0e;font-family:inherit;font-size:15px;font-weight:700;cursor:pointer}
code{color:#2be38c;word-break:break-all;font-size:13px}</style></head>
<body><div class="card"><h2>Approve Workspace Access</h2>
<p>Identity: <code>${escapeHtml(auth.email)}</code><br>Client: <strong>${escapeHtml(client.name)}</strong><br>Redirect: <code>${escapeHtml(redirectUri)}</code></p>
<form method="POST" action="/authorize"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}"><button type="submit">Approve Access</button></form>
</div></body></html>`;
          return new Response(html, {
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "Cache-Control": "no-store",
              "X-Frame-Options": "DENY",
              "Content-Security-Policy": "frame-ancestors 'none'",
              "Set-Cookie": `${OAUTH_CSRF_COOKIE}=${csrf}; Path=/authorize; HttpOnly; Secure; SameSite=Lax; Max-Age=300`,
            },
          });
        }

        if (req.method === "POST") {
          if (req.headers.get("Origin") !== url.origin) return new Response("Origin mismatch", { status: 403 });
          const sfs = req.headers.get("Sec-Fetch-Site");
          if (sfs && sfs !== "same-origin") return new Response("Cross-site rejected", { status: 403 });
          let form: FormData;
          try {
            form = await req.formData();
          } catch {
            return new Response("Malformed form", { status: 400 });
          }
          const csrfForm = String(form.get("csrf") || "");
          const csrfCookie = getCookie(req, OAUTH_CSRF_COOKIE) || "";
          if (!csrfForm || !csrfCookie || !(await constantTimeEquals(csrfForm, csrfCookie))) {
            return new Response("Invalid CSRF", { status: 403 });
          }
          const csrfHash = await sha256Hex(csrfForm);
          const csrfClaim = await env.WORKSPACE_BUCKET.put(`_sys/oauth_csrf_used/${csrfHash}`, "1", { onlyIf: { etagDoesNotMatch: "*" } });
          if (csrfClaim === null) return new Response("CSRF already used", { status: 403 });
          const key = `_sys/oauth_csrf/${csrfHash}`;
          const obj = await env.WORKSPACE_BUCKET.get(key);
          if (!obj) return new Response("Authorization expired", { status: 400 });
          const saved = (await obj.json()) as {
            client_id: string;
            redirect_uri: string;
            code_challenge: string;
            state: string;
            resource: string;
            scope: string;
            email: string;
            exp: number;
          };
          await env.WORKSPACE_BUCKET.delete(key);
          if (saved.email !== auth.email || saved.exp < Math.floor(Date.now() / 1000)) {
            return new Response("Authorization expired", { status: 400 });
          }

          const code = randomToken(32);
          const rec: StoredAuthCode = {
            client_id: saved.client_id,
            redirect_uri: saved.redirect_uri,
            code_challenge: saved.code_challenge,
            resource: saved.resource,
            scope: saved.scope,
            email: auth.email,
          };
          await env.WORKSPACE_KV.put(`code:${await sha256Hex(code)}`, JSON.stringify(rec), { expirationTtl: 300 });
          const target = new URL(saved.redirect_uri);
          target.searchParams.set("code", code);
          if (saved.state) target.searchParams.set("state", saved.state);
          return new Response(null, {
            status: 302,
            headers: {
              Location: target.toString(),
              "Set-Cookie": `${OAUTH_CSRF_COOKIE}=; Path=/authorize; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
            },
          });
        }
        return new Response("Method Not Allowed", { status: 405 });
      }

      if (path === "/token") {
        if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
        let params: URLSearchParams;
        try {
          if ((req.headers.get("Content-Type") || "").includes("application/json")) {
            params = new URLSearchParams((await req.json()) as Record<string, string>);
          } else {
            params = new URLSearchParams(await req.text());
          }
        } catch {
          return jsonResp({ error: "invalid_request" }, 400, corsHeaders(req, issuer, true));
        }

        const grant = params.get("grant_type") || "";
        if (grant === "authorization_code") {
          const code = params.get("code") || "";
          const verifier = params.get("code_verifier") || "";
          const redirectUri = params.get("redirect_uri") || "";
          const clientId = params.get("client_id") || "";
          const resource = (params.get("resource") || "").replace(/\/+$/, "");
          if (!code || !verifier || !redirectUri || !clientId || !PKCE_VERIFIER_RE.test(verifier)) {
            return jsonResp({ error: "invalid_request" }, 400, corsHeaders(req, issuer, true));
          }
          const codeHash = await sha256Hex(code);
          const claim = await env.WORKSPACE_BUCKET.put(`_sys/oauth_used/code-${codeHash}`, "1", { onlyIf: { etagDoesNotMatch: "*" } });
          if (claim === null) return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          const key = `code:${codeHash}`;
          const raw = await env.WORKSPACE_KV.get(key);
          if (!raw) return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          await env.WORKSPACE_KV.delete(key);
          const rec = JSON.parse(raw) as StoredAuthCode;
          if (rec.redirect_uri !== redirectUri || rec.client_id !== clientId) {
            return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          }
          if (resource && resource !== rec.resource && resource !== `${issuer}/mcp`) {
            return jsonResp({ error: "invalid_target" }, 400, corsHeaders(req, issuer, true));
          }
          if (!(await constantTimeEquals(await sha256Base64Url(verifier), rec.code_challenge))) {
            return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          }
          const accessToken = randomToken(32);
          const refreshToken = randomToken(32);
          const ttl = 60 * 60 * 24 * 30;
          await Promise.all([
            env.WORKSPACE_KV.put(`tok:${await sha256Hex(accessToken)}`, JSON.stringify(rec), { expirationTtl: ttl }),
            env.WORKSPACE_KV.put(`ref:${await sha256Hex(refreshToken)}`, JSON.stringify(rec), { expirationTtl: 60 * 60 * 24 * 90 }),
          ]);
          return jsonResp({ access_token: accessToken, token_type: "Bearer", expires_in: ttl, refresh_token: refreshToken, scope: rec.scope }, 200, corsHeaders(req, issuer, true));
        }

        if (grant === "refresh_token") {
          const ref = params.get("refresh_token") || "";
          const clientId = params.get("client_id") || "";
          if (!ref || !clientId) return jsonResp({ error: "invalid_request" }, 400, corsHeaders(req, issuer, true));
          const refHash = await sha256Hex(ref);
          const claim = await env.WORKSPACE_BUCKET.put(`_sys/oauth_used/ref-${refHash}`, "1", { onlyIf: { etagDoesNotMatch: "*" } });
          if (claim === null) return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          const refKey = `ref:${refHash}`;
          const raw = await env.WORKSPACE_KV.get(refKey);
          if (!raw) return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          const rec = JSON.parse(raw) as StoredAuthCode;
          if (rec.client_id !== clientId) return jsonResp({ error: "invalid_grant" }, 400, corsHeaders(req, issuer, true));
          const accessToken = randomToken(32);
          const nextRefresh = randomToken(32);
          const ttl = 60 * 60 * 24 * 30;
          await Promise.all([
            env.WORKSPACE_KV.delete(refKey),
            env.WORKSPACE_KV.put(`tok:${await sha256Hex(accessToken)}`, JSON.stringify(rec), { expirationTtl: ttl }),
            env.WORKSPACE_KV.put(`ref:${await sha256Hex(nextRefresh)}`, JSON.stringify(rec), { expirationTtl: 60 * 60 * 24 * 90 }),
          ]);
          return jsonResp({ access_token: accessToken, token_type: "Bearer", expires_in: ttl, refresh_token: nextRefresh, scope: rec.scope }, 200, corsHeaders(req, issuer, true));
        }
        return jsonResp({ error: "unsupported_grant_type" }, 400, corsHeaders(req, issuer, true));
      }

      if (path === "/mcp") {
        const origin = req.headers.get("Origin");
        if (origin && !isOriginAllowed(origin, issuer)) return new Response("Forbidden origin", { status: 403 });
        if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405, headers: { Allow: "POST, OPTIONS", ...corsHeaders(req, issuer) } });

        const auth = await authorizeMcp(req, env);
        if (!auth.ok) {
          return jsonResp(
            { error: "unauthorized" },
            401,
            {
              ...corsHeaders(req, issuer),
              "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${issuer}/.well-known/oauth-protected-resource/mcp"`,
            },
          );
        }

        let rpc: JsonRpcRequest;
        try {
          const parsed = (await req.json()) as unknown;
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } }, 200, corsHeaders(req, issuer));
          }
          rpc = parsed as JsonRpcRequest;
        } catch {
          return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 200, corsHeaders(req, issuer));
        }
        if (rpc.id === undefined && typeof rpc.method === "string" && rpc.method.startsWith("notifications/")) {
          return new Response(null, { status: 202, headers: corsHeaders(req, issuer) });
        }

        switch (rpc.method) {
          case "initialize":
            return jsonResp(
              {
                jsonrpc: "2.0",
                id: rpc.id ?? null,
                result: {
                  protocolVersion: "2025-03-26",
                  capabilities: { tools: { listChanged: false }, prompts: { listChanged: false } },
                  serverInfo: { name: serverName, version: serverVersion },
                },
              },
              200,
              corsHeaders(req, issuer),
            );
          case "ping":
            return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, result: {} }, 200, corsHeaders(req, issuer));
          case "tools/list":
            return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, result: { tools: buildToolsList(env) } }, 200, corsHeaders(req, issuer));
          case "tools/call": {
            const p = rpc.params && typeof rpc.params === "object" && !Array.isArray(rpc.params) ? rpc.params : {};
            const tName = typeof p.name === "string" ? p.name : "";
            const tArgs = (p.arguments && typeof p.arguments === "object" && !Array.isArray(p.arguments) ? p.arguments : {}) as Record<string, unknown>;
            const result = await handleToolCall(tName, tArgs, env, auth.actor, issuer);
            return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, result }, 200, corsHeaders(req, issuer));
          }
          case "prompts/list": {
            const skills = await listSkills(env);
            return jsonResp(
              {
                jsonrpc: "2.0",
                id: rpc.id ?? null,
                result: {
                  prompts: skills.map((s) => ({
                    name: `skill:${s.slug}`,
                    description: s.description,
                    arguments: [{ name: "context", description: "Optional task details", required: false }],
                  })),
                },
              },
              200,
              corsHeaders(req, issuer),
            );
          }
          case "prompts/get": {
            const p = rpc.params && typeof rpc.params === "object" && !Array.isArray(rpc.params) ? rpc.params : {};
            const slug = (typeof p.name === "string" ? p.name : "").replace(/^skill:/, "");
            if (!slug || /[\\/]/.test(slug) || slug.includes("..")) {
              return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32602, message: "Invalid skill name" } }, 200, corsHeaders(req, issuer));
            }
            const clean = sanitizeWorkspacePath(`skills/${slug}/SKILL.md`);
            if (!clean) {
              return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32602, message: "Invalid skill path" } }, 200, corsHeaders(req, issuer));
            }
            const obj = await env.WORKSPACE_BUCKET.get(clean);
            if (!obj) {
              return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32602, message: `Skill not found: ${slug}` } }, 200, corsHeaders(req, issuer));
            }
            const text = await obj.text();
            if (isLocalOnlyMarkdown(text)) {
              return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32602, message: "Restricted skill" } }, 200, corsHeaders(req, issuer));
            }
            const promptArgs = (p.arguments && typeof p.arguments === "object" && !Array.isArray(p.arguments) ? p.arguments : {}) as Record<string, unknown>;
            const extraCtx = typeof promptArgs.context === "string" && promptArgs.context.trim() ? `\n\n## Task Context\n${promptArgs.context.trim()}` : "";
            const bodyText = scrubSecrets(text + extraCtx, env).text;
            return jsonResp(
              {
                jsonrpc: "2.0",
                id: rpc.id ?? null,
                result: { description: `Skill: ${slug}`, messages: [{ role: "user", content: { type: "text", text: bodyText } }] },
              },
              200,
              corsHeaders(req, issuer),
            );
          }
          default:
            if (rpc.id === undefined) return new Response(null, { status: 202, headers: corsHeaders(req, issuer) });
            return jsonResp({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32601, message: `Method not found: ${rpc.method ?? ""}` } }, 200, corsHeaders(req, issuer));
        }
      }

      return new Response("Not Found", { status: 404 });
    },
  };
}
