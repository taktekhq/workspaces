import { getApproval } from "../core/approvals";
import { isLocalOnlyMarkdown, sanitizeWorkspacePath, scrubSecrets } from "../core/security";
import type { WorkspaceProvider } from "../core/types";

const MAX_FILE_BYTES = 256 * 1024;
const MAX_SEARCH_OBJECTS = 40;

export const filesProvider: WorkspaceProvider = {
  id: "files",
  name: "Shared Workspace Files & Skills",
  description: "Shared R2 scratchpad (ws/) for cross-agent handoffs, skill reading, and approval status checks.",
  isConfigured: (env) => Boolean(env.WORKSPACE_BUCKET),
  actions: [
    {
      id: "files.list",
      provider: "files",
      tier: "read",
      description: "List shared agent scratch files under ws/.",
      tags: ["files", "workspace", "handoff", "drive", "ls"],
      params: { prefix: { type: "string", description: "Optional subfolder under ws/ (e.g. plans/)" } },
      example: { prefix: "plans/" },
      run: async (args, { env }) => {
        let sub = "";
        if (typeof args.prefix === "string" && args.prefix.trim()) {
          const clean = sanitizeWorkspacePath(args.prefix.trim().replace(/\/+$/, ""));
          if (!clean) throw new Error("Invalid prefix path");
          sub = clean + "/";
        }
        const listed = await env.WORKSPACE_BUCKET.list({ prefix: `ws/${sub}`, limit: 100 });
        return {
          files: listed.objects.map((o) => ({ path: o.key.slice(3), bytes: o.size, uploaded: o.uploaded.toISOString() })),
        };
      },
    },
    {
      id: "files.read",
      provider: "files",
      tier: "read",
      description: "Read a shared agent scratch file under ws/.",
      tags: ["read", "file", "handoff", "note"],
      params: { path: { type: "string", required: true, description: "Relative path inside ws/ (e.g. plans/spec.md)" } },
      example: { path: "plans/spec.md" },
      run: async (args, { env }) => {
        const clean = sanitizeWorkspacePath(String(args.path || ""));
        if (!clean) throw new Error("Invalid path (must be relative, no .., no leading / or _)");
        const obj = await env.WORKSPACE_BUCKET.get(`ws/${clean}`);
        if (!obj) throw new Error(`File not found: ws/${clean}`);
        return { path: clean, content: await obj.text() };
      },
    },
    {
      id: "files.write",
      provider: "files",
      tier: "draft",
      description: "Write a shared UTF-8 text file under ws/ (max 256 KB; secrets auto-scrubbed).",
      tags: ["write", "save", "handoff", "share", "draft"],
      params: {
        path: { type: "string", required: true, description: "Relative path inside ws/ (e.g. plans/spec.md)" },
        content: { type: "string", required: true, description: "UTF-8 text content (max 256 KB)" },
      },
      example: { path: "plans/spec.md", content: "# Draft plan\n" },
      run: async (args, { env }) => {
        const clean = sanitizeWorkspacePath(String(args.path || ""));
        if (!clean) throw new Error("Invalid path (must be relative, no .., no leading / or _)");
        const raw = String(args.content ?? "");
        const scrubbed = scrubSecrets(raw, env);
        const bytes = new TextEncoder().encode(scrubbed.text);
        if (bytes.byteLength > MAX_FILE_BYTES) throw new Error(`File exceeds ${MAX_FILE_BYTES} byte limit`);
        await env.WORKSPACE_BUCKET.put(`ws/${clean}`, bytes, {
          httpMetadata: { contentType: "text/plain; charset=utf-8" },
        });
        return { saved: clean, bytes: bytes.byteLength, secrets_scrubbed: scrubbed.redacted };
      },
    },
    {
      id: "files.delete",
      provider: "files",
      tier: "approve",
      description: "Delete a shared file under ws/ (requires Tier-3 approval).",
      tags: ["delete", "remove", "rm", "file"],
      params: { path: { type: "string", required: true, description: "Relative path inside ws/" } },
      example: { path: "plans/old.md" },
      validate: (args) => {
        if (!sanitizeWorkspacePath(String(args.path || ""))) throw new Error("Invalid path");
      },
      run: async (args, { env }) => {
        const clean = sanitizeWorkspacePath(String(args.path || ""));
        if (!clean) throw new Error("Invalid path");
        await env.WORKSPACE_BUCKET.delete(`ws/${clean}`);
        return { deleted: clean };
      },
    },
    {
      id: "files.search",
      provider: "files",
      tier: "read",
      description: "Search across up to 40 shared scratch files under ws/.",
      tags: ["search", "grep", "find", "files"],
      params: { query: { type: "string", required: true, description: "Keyword or phrase" } },
      example: { query: "migration" },
      run: async (args, { env }) => {
        const q = String(args.query || "").trim().toLowerCase();
        if (!q) throw new Error("query is required");
        const listed = await env.WORKSPACE_BUCKET.list({ prefix: "ws/", limit: MAX_SEARCH_OBJECTS });
        const hits: Array<{ path: string; snippet: string }> = [];
        for (const objMeta of listed.objects) {
          if (hits.length >= 10) break;
          if (objMeta.size > MAX_FILE_BYTES) continue;
          const obj = await env.WORKSPACE_BUCKET.get(objMeta.key);
          if (!obj) continue;
          const text = await obj.text();
          const idx = text.toLowerCase().indexOf(q);
          if (idx >= 0) {
            const start = Math.max(0, idx - 60);
            hits.push({ path: objMeta.key.slice(3), snippet: text.slice(start, start + 200).replace(/\s+/g, " ").trim() });
          }
        }
        return { query: q, hits };
      },
    },
    {
      id: "files.read_skill",
      provider: "files",
      tier: "read",
      description: "Read a workspace skill playbook (skills/<name>/SKILL.md) on clients without MCP Prompts.",
      tags: ["skill", "playbook", "instructions"],
      params: { name: { type: "string", required: true, description: "Skill folder name (e.g. cloudflare)" } },
      example: { name: "cloudflare" },
      run: async (args, { env }) => {
        const slug = String(args.name || "").trim().replace(/^skill:/, "");
        if (!slug || /[\\/]/.test(slug) || slug.includes("..")) throw new Error("Invalid skill name");
        const clean = sanitizeWorkspacePath(`skills/${slug}/SKILL.md`);
        if (!clean) throw new Error("Invalid skill path");
        const obj = await env.WORKSPACE_BUCKET.get(clean);
        if (!obj) throw new Error(`Skill not found: ${slug}`);
        const text = await obj.text();
        if (isLocalOnlyMarkdown(text)) throw new Error("Restricted skill");
        return { skill: slug, content: text };
      },
    },
    {
      id: "files.approval_status",
      provider: "files",
      tier: "read",
      description: "Check the status and result of a Tier-3 approval request by ID.",
      tags: ["approval", "status", "pending", "confirm"],
      params: { id: { type: "string", required: true, description: "Approval ID returned by cap_run" } },
      example: { id: "abc123" },
      run: async (args, { env }) => {
        const rec = await getApproval(env, String(args.id || ""));
        if (!rec) throw new Error("Approval ID not found");
        return {
          id: rec.id,
          action: rec.action,
          status: rec.status,
          decided_by: rec.decided_by,
          decided_at: rec.decided_at,
          result_summary: rec.result_summary,
        };
      },
    },
  ],
};
