import { verifyAccessJwt } from "./access";
import { canonicalJson, constantTimeEquals, escapeHtml, getCookie, randomToken, scrubSecrets, sha256Hex } from "./security";
import type { ActionDef, ApprovalRecord, AuditRecord, PermissionTier, WorkspaceEnv } from "./types";

const APPROVE_CSRF_COOKIE = "ws_approve_csrf";
const APPROVAL_TTL_SECS = 15 * 60;

export async function writeAudit(env: WorkspaceEnv, rec: AuditRecord): Promise<void> {
  const day = rec.ts.slice(0, 10);
  const key = `_sys/audit/${day}/${Date.now()}-${randomToken(4)}.json`;
  const clean = {
    ...rec,
    summary: scrubSecrets(rec.summary, env).text.slice(0, 500),
  };
  await env.WORKSPACE_BUCKET.put(key, JSON.stringify(clean), {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
  });
}

export async function createPendingApproval(
  env: WorkspaceEnv,
  action: ActionDef,
  args: Record<string, unknown>,
  actor: string,
): Promise<ApprovalRecord> {
  const id = randomToken(16);
  const canon = canonicalJson(args);
  const rec: ApprovalRecord = {
    id,
    action: action.id,
    provider: action.provider,
    args,
    args_sha256: await sha256Hex(canon),
    actor,
    created_at: new Date().toISOString(),
    expires_at: Math.floor(Date.now() / 1000) + APPROVAL_TTL_SECS,
    status: "pending",
  };
  await env.WORKSPACE_BUCKET.put(`_sys/approvals/${id}.json`, JSON.stringify(rec), {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
  });
  return rec;
}

export async function getApproval(env: WorkspaceEnv, id: string): Promise<ApprovalRecord | null> {
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(id)) return null;
  const obj = await env.WORKSPACE_BUCKET.get(`_sys/approvals/${id}.json`);
  if (!obj) return null;
  return (await obj.json()) as ApprovalRecord;
}

/**
 * Atomically claims an approval via R2 conditional put (etagDoesNotMatch: "*") BEFORE executing,
 * verifies args_sha256 integrity, and returns HTTP 502 if the approved action throws.
 */
export async function executeApprovalDecision(
  env: WorkspaceEnv,
  id: string,
  decision: "approve" | "reject",
  decidedBy: string,
  actionMap: Map<string, ActionDef>,
  expectedArgsSha256?: string,
): Promise<{ status: number; record?: ApprovalRecord; error?: string }> {
  const rec = await getApproval(env, id);
  if (!rec) return { status: 404, error: "Approval not found" };
  if (rec.status !== "pending") return { status: 409, record: rec, error: `Already ${rec.status}` };
  if (rec.expires_at < Math.floor(Date.now() / 1000)) {
    return { status: 410, record: rec, error: "Approval expired" };
  }

  const computedHash = await sha256Hex(canonicalJson(rec.args));
  if (!(await constantTimeEquals(computedHash, rec.args_sha256))) {
    return { status: 409, record: rec, error: "Approval args integrity check failed" };
  }
  if (expectedArgsSha256 && !(await constantTimeEquals(expectedArgsSha256, rec.args_sha256))) {
    return { status: 409, record: rec, error: "Approval args hash mismatch" };
  }

  const claim = await env.WORKSPACE_BUCKET.put(
    `_sys/approvals/claimed/${id}`,
    JSON.stringify({ decision, decidedBy, at: new Date().toISOString() }),
    { onlyIf: { etagDoesNotMatch: "*" } },
  );
  if (claim === null) {
    return { status: 409, record: rec, error: "Approval already claimed" };
  }

  rec.decided_by = decidedBy;
  rec.decided_at = new Date().toISOString();

  if (decision === "reject") {
    rec.status = "rejected";
    rec.result_summary = "Rejected by operator";
    await env.WORKSPACE_BUCKET.put(`_sys/approvals/${id}.json`, JSON.stringify(rec));
    await writeAudit(env, {
      ts: rec.decided_at,
      actor: decidedBy,
      action: rec.action,
      provider: rec.provider,
      tier: "approve",
      status: "rejected",
      summary: `Rejected approval ${id}`,
    });
    return { status: 200, record: rec };
  }

  const def = actionMap.get(rec.action);
  if (!def) {
    rec.status = "failed";
    rec.result_summary = `Action ${rec.action} is no longer registered`;
    await env.WORKSPACE_BUCKET.put(`_sys/approvals/${id}.json`, JSON.stringify(rec));
    return { status: 400, record: rec, error: rec.result_summary };
  }

  try {
    if (def.validate) await def.validate(rec.args, env);
    const out = await def.run(rec.args, { env, actor: decidedBy });
    const rawStr = typeof out === "string" ? out : JSON.stringify(out, null, 2);
    rec.status = "approved";
    rec.result_summary = scrubSecrets(rawStr, env).text.slice(0, 4000);
  } catch (err) {
    rec.status = "failed";
    rec.result_summary = scrubSecrets(err instanceof Error ? err.message : String(err), env).text.slice(0, 1000);
  }

  await env.WORKSPACE_BUCKET.put(`_sys/approvals/${id}.json`, JSON.stringify(rec));
  await writeAudit(env, {
    ts: new Date().toISOString(),
    actor: decidedBy,
    action: rec.action,
    provider: rec.provider,
    tier: "approve" as PermissionTier,
    status: rec.status === "approved" ? "approved_ok" : "error",
    summary: rec.result_summary || rec.status,
  });
  return { status: rec.status === "approved" ? 200 : 502, record: rec, error: rec.status === "failed" ? rec.result_summary : undefined };
}

export async function handleApprovePage(
  req: Request,
  env: WorkspaceEnv,
  id: string,
  actionMap: Map<string, ActionDef>,
): Promise<Response> {
  const mode = (env.AUTH_MODE || "cli_only").toLowerCase();
  const approveAud = env.APPROVE_ACCESS_AUD || env.ACCESS_AUD || "";
  if (mode !== "access" || !env.ACCESS_TEAM_DOMAIN || !approveAud || !env.ACCESS_ALLOWED_EMAILS) {
    return new Response(
      "Browser approvals require AUTH_MODE=access with Cloudflare Zero Trust Access configured. Use CLI `npm run approve " + id + "` in cli_only mode.",
      { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } },
    );
  }

  const auth = await verifyAccessJwt(req, env.ACCESS_TEAM_DOMAIN, approveAud, env.ACCESS_ALLOWED_EMAILS);
  if (!auth.ok) return new Response("Access denied.", { status: 403 });

  const url = new URL(req.url);
  if (req.method === "GET") {
    const rec = await getApproval(env, id);
    if (!rec) return new Response("Approval not found.", { status: 404 });
    const csrf = randomToken(24);
    await env.WORKSPACE_BUCKET.put(
      `_sys/csrf/${await sha256Hex(csrf)}`,
      JSON.stringify({ id, email: auth.email, args_sha256: rec.args_sha256, exp: Math.floor(Date.now() / 1000) + 600 }),
    );
    const argsPretty = scrubSecrets(JSON.stringify(rec.args, null, 2), env).text;
    const isPending = rec.status === "pending" && rec.expires_at >= Math.floor(Date.now() / 1000);

    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve Action</title>
<style>body{font-family:ui-monospace,Menlo,monospace;max-width:560px;margin:48px auto;padding:0 16px;background:#0d0d0e;color:#f4f2ee;line-height:1.5}
.card{border:1px solid #30363d;background:#161b22;border-radius:10px;padding:24px}
pre{background:#0d0d0e;border:1px solid #30363d;padding:12px;border-radius:8px;overflow:auto;white-space:pre-wrap;word-break:break-all;font-size:13px}
.row{display:flex;gap:12px;margin-top:16px}
button{flex:1;padding:12px;border:0;border-radius:8px;font-family:inherit;font-size:14px;font-weight:700;cursor:pointer}
.ok{background:#2be38c;color:#0d0d0e}
.no{background:#30363d;color:#f4f2ee}
.muted{color:#9a9aa0;font-size:13px}</style></head>
<body><div class="card">
<h2>Approve Tier-3 Action</h2>
<p class="muted">Verified: <code>${escapeHtml(auth.email)}</code> | Status: <strong>${escapeHtml(rec.status)}</strong></p>
<p><strong>Action:</strong> <code>${escapeHtml(rec.action)}</code><br><strong>Requested by:</strong> <code>${escapeHtml(rec.actor)}</code></p>
<pre>${escapeHtml(argsPretty)}</pre>
${
  isPending
    ? `<form method="POST" action="/approve/${escapeHtml(id)}">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<div class="row">
  <button class="ok" type="submit" name="decision" value="approve">Approve &amp; Execute</button>
  <button class="no" type="submit" name="decision" value="reject">Reject</button>
</div></form>`
    : `<p><strong>Result:</strong></p><pre>${escapeHtml(rec.result_summary || rec.status)}</pre>`
}
</div></body></html>`;

    return new Response(html, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "frame-ancestors 'none'",
        "Set-Cookie": `${APPROVE_CSRF_COOKIE}=${csrf}; Path=/approve; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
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
      return new Response("Bad form", { status: 400 });
    }
    const csrfForm = String(form.get("csrf") || "");
    const csrfCookie = getCookie(req, APPROVE_CSRF_COOKIE) || "";
    const decision = String(form.get("decision") || "") === "approve" ? "approve" : "reject";
    if (!csrfForm || !csrfCookie || !(await constantTimeEquals(csrfForm, csrfCookie))) {
      return new Response("Invalid CSRF token", { status: 403 });
    }
    const csrfHash = await sha256Hex(csrfForm);
    const csrfClaim = await env.WORKSPACE_BUCKET.put(`_sys/csrf_used/${csrfHash}`, "1", { onlyIf: { etagDoesNotMatch: "*" } });
    if (csrfClaim === null) return new Response("CSRF token already used", { status: 403 });
    const csrfKey = `_sys/csrf/${csrfHash}`;
    const csrfObj = await env.WORKSPACE_BUCKET.get(csrfKey);
    if (!csrfObj) return new Response("Expired CSRF token", { status: 403 });
    const csrfData = (await csrfObj.json()) as { id: string; email: string; args_sha256?: string; exp: number };
    await env.WORKSPACE_BUCKET.delete(csrfKey);
    if (csrfData.id !== id || csrfData.email !== auth.email || csrfData.exp < Math.floor(Date.now() / 1000)) {
      return new Response("CSRF mismatch", { status: 403 });
    }

    const res = await executeApprovalDecision(env, id, decision, auth.email, actionMap, csrfData.args_sha256);
    const outText = res.record?.result_summary || res.error || "Done";
    return new Response(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Approval Result</title>
<style>body{font-family:ui-monospace,Menlo,monospace;max-width:560px;margin:48px auto;padding:0 16px;background:#0d0d0e;color:#f4f2ee}
pre{background:#161b22;border:1px solid #30363d;padding:12px;border-radius:8px;white-space:pre-wrap;word-break:break-all}</style></head>
<body><h2>Status: ${escapeHtml(res.record?.status || String(res.status))}</h2><pre>${escapeHtml(outText)}</pre></body></html>`,
      { status: res.status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } },
    );
  }

  return new Response("Method Not Allowed", { status: 405 });
}

export async function handleCliApprovalApi(
  req: Request,
  env: WorkspaceEnv,
  id: string,
  actionMap: Map<string, ActionDef>,
): Promise<Response> {
  if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
  const authHeader = req.headers.get("Authorization") || "";
  const m = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!m || !env.WORKSPACE_ADMIN_TOKEN || !(await constantTimeEquals(m[1].trim(), env.WORKSPACE_ADMIN_TOKEN))) {
    return new Response(JSON.stringify({ error: "unauthorized" }), { status: 401, headers: { "Content-Type": "application/json" } });
  }
  let body: { decision?: string };
  try {
    const parsed = (await req.json()) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return new Response(JSON.stringify({ error: "invalid_json" }), { status: 400, headers: { "Content-Type": "application/json" } });
    }
    body = parsed as { decision?: string };
  } catch {
    return new Response(JSON.stringify({ error: "invalid_json" }), { status: 400, headers: { "Content-Type": "application/json" } });
  }
  if (body.decision !== "approve" && body.decision !== "reject") {
    return new Response(JSON.stringify({ error: "decision must be approve or reject" }), { status: 400, headers: { "Content-Type": "application/json" } });
  }
  const res = await executeApprovalDecision(env, id, body.decision, "cli-admin", actionMap);
  return new Response(JSON.stringify(res), { status: res.status, headers: { "Content-Type": "application/json" } });
}
