import type { WorkspaceEnv, WorkspaceProvider } from "../core/types";

function parseRepo(args: Record<string, unknown>): { owner: string; repo: string } {
  if (typeof args.repo === "string" && args.repo.includes("/")) {
    const [o, r] = args.repo.split("/", 2);
    return { owner: o.trim(), repo: r.trim() };
  }
  return { owner: String(args.owner || "").trim(), repo: String(args.repo || "").trim() };
}

function isDraftAllowedRepo(env: WorkspaceEnv, owner: string, repo: string): boolean {
  const allow = (env.GITHUB_DRAFT_REPOS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return allow.includes(`${owner}/${repo}`.toLowerCase());
}

async function gh(env: WorkspaceEnv, path: string, init: RequestInit = {}): Promise<unknown> {
  if (!env.GITHUB_TOKEN) throw new Error("GITHUB_TOKEN is not configured");
  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${env.GITHUB_TOKEN}`);
  headers.set("Accept", "application/vnd.github+json");
  headers.set("User-Agent", "taktek-workspaces/1.0");
  headers.set("X-GitHub-Api-Version", "2022-11-28");
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const r = await fetch(`https://api.github.com${path}`, { ...init, headers });
  if (!r.ok) throw new Error(`GitHub API HTTP ${r.status}`);
  return r.json();
}

export const githubProvider: WorkspaceProvider = {
  id: "github",
  name: "GitHub",
  description: "Read repos, files, issues, and PRs; create/comment issues (allowlisted draft or Tier-3 approve); merge PRs (Tier-3 approve).",
  isConfigured: (env) => Boolean(env.GITHUB_TOKEN),
  actions: [
    {
      id: "github.list_repos",
      provider: "github",
      tier: "read",
      description: "List recently updated GitHub repositories accessible to the configured token.",
      tags: ["git", "repo", "code", "github"],
      params: { limit: { type: "number", description: "Max repos (1-30, default 15)" } },
      example: { limit: 10 },
      run: async (args, { env }) => {
        const limit = Math.min(30, Math.max(1, Number(args.limit || 15)));
        const repos = (await gh(env, `/user/repos?sort=updated&per_page=${limit}`)) as Array<{
          full_name: string;
          private: boolean;
          default_branch: string;
          updated_at: string;
          html_url: string;
        }>;
        return repos.map((r) => ({
          repo: r.full_name,
          private: r.private,
          default_branch: r.default_branch,
          updated_at: r.updated_at,
          url: r.html_url,
        }));
      },
    },
    {
      id: "github.read_file",
      provider: "github",
      tier: "read",
      description: "Read a UTF-8 file from a GitHub repository (untrusted_content wrapped).",
      tags: ["git", "file", "source", "code", "read"],
      params: {
        repo: { type: "string", required: true, description: "owner/repo" },
        path: { type: "string", required: true, description: "File path in repo" },
        ref: { type: "string", description: "Optional branch or commit SHA" },
      },
      example: { repo: "owner/repo", path: "README.md" },
      run: async (args, { env }) => {
        const { owner, repo } = parseRepo(args);
        const fpath = String(args.path || "").replace(/^\/+/, "");
        if (!owner || !repo || !fpath) throw new Error("repo (owner/name) and path are required");
        const qs = args.ref ? `?ref=${encodeURIComponent(String(args.ref))}` : "";
        const data = (await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${fpath}${qs}`)) as {
          content?: string;
          encoding?: string;
          sha?: string;
          size?: number;
        };
        const rawB64 = data.content && data.encoding === "base64" ? atob(data.content.replace(/\n/g, "")) : "";
        const text = rawB64 ? new TextDecoder().decode(Uint8Array.from(rawB64, (c) => c.charCodeAt(0))) : "";
        return { untrusted_content: true, repo: `${owner}/${repo}`, path: fpath, sha: data.sha, content: text.slice(0, 24000) };
      },
    },
    {
      id: "github.list_issues",
      provider: "github",
      tier: "read",
      description: "List open issues (excluding PRs) in a repository.",
      tags: ["issues", "bugs", "tasks", "github"],
      params: {
        repo: { type: "string", required: true, description: "owner/repo" },
        limit: { type: "number", description: "Max issues (1-25, default 15)" },
      },
      example: { repo: "owner/repo", limit: 10 },
      run: async (args, { env }) => {
        const { owner, repo } = parseRepo(args);
        const limit = Math.min(25, Math.max(1, Number(args.limit || 15)));
        const items = (await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues?state=open&per_page=${limit}`)) as Array<{
          number: number;
          title: string;
          html_url: string;
          pull_request?: unknown;
          labels: Array<{ name: string }>;
        }>;
        return {
          untrusted_content: true,
          issues: items
            .filter((i) => !i.pull_request)
            .map((i) => ({ number: i.number, title: i.title, labels: i.labels.map((l) => l.name), url: i.html_url })),
        };
      },
    },
    {
      id: "github.list_prs",
      provider: "github",
      tier: "read",
      description: "List open pull requests in a repository.",
      tags: ["pr", "pull request", "review", "github"],
      params: { repo: { type: "string", required: true, description: "owner/repo" } },
      example: { repo: "owner/repo" },
      run: async (args, { env }) => {
        const { owner, repo } = parseRepo(args);
        const prs = (await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls?state=open&per_page=15`)) as Array<{
          number: number;
          title: string;
          html_url: string;
          head: { ref: string };
          base: { ref: string };
        }>;
        return {
          untrusted_content: true,
          prs: prs.map((p) => ({ number: p.number, title: p.title, head: p.head.ref, base: p.base.ref, url: p.html_url })),
        };
      },
    },
    {
      id: "github.create_issue",
      provider: "github",
      tier: "approve",
      description: "Create a GitHub issue (draft on GITHUB_DRAFT_REPOS allowlist; Tier-3 approve on all other repos).",
      tags: ["issue", "create", "ticket", "github"],
      params: {
        repo: { type: "string", required: true, description: "owner/repo" },
        title: { type: "string", required: true, description: "Issue title" },
        body: { type: "string", description: "Issue body" },
      },
      example: { repo: "owner/repo", title: "Fix timeout", body: "Details" },
      resolveTier: (args, env) => {
        const { owner, repo } = parseRepo(args);
        return isDraftAllowedRepo(env, owner, repo) ? "draft" : "approve";
      },
      run: async (args, { env }) => {
        const { owner, repo } = parseRepo(args);
        const created = (await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues`, {
          method: "POST",
          body: JSON.stringify({ title: String(args.title || "").slice(0, 200), body: String(args.body || "").slice(0, 8000) }),
        })) as { number: number; html_url: string };
        return { number: created.number, url: created.html_url };
      },
    },
    {
      id: "github.merge_pr",
      provider: "github",
      tier: "approve",
      description: "Squash-merge an open pull request (always requires Tier-3 human approval).",
      tags: ["merge", "pr", "ship", "github"],
      params: {
        repo: { type: "string", required: true, description: "owner/repo" },
        pull_number: { type: "number", required: true, description: "Pull request number" },
      },
      example: { repo: "owner/repo", pull_number: 12 },
      run: async (args, { env }) => {
        const { owner, repo } = parseRepo(args);
        const num = Math.trunc(Number(args.pull_number));
        if (!owner || !repo || num <= 0) throw new Error("repo and pull_number are required");
        const res = (await gh(env, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${num}/merge`, {
          method: "PUT",
          body: JSON.stringify({ merge_method: "squash" }),
        })) as { merged?: boolean; sha?: string; message?: string };
        return { merged: Boolean(res.merged), sha: res.sha, message: res.message };
      },
    },
  ],
};
