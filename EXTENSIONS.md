# Extending `@taktekhq/workspaces`

Extend your workspace in 3 ways without modifying core auth, OAuth 2.1, or approval locking.

## 1. Add a Tool Provider (1 File)

Create `src/providers/linear.ts`:

```ts
import type { WorkspaceProvider } from "../core/types";

export const linearProvider: WorkspaceProvider = {
  id: "linear",
  name: "Linear",
  description: "Read issues and create drafts in Linear.",
  isConfigured: (env) => Boolean(env.LINEAR_API_KEY),
  actions: [
    {
      id: "linear.list_issues",
      provider: "linear",
      tier: "read",
      description: "List assigned open issues.",
      tags: ["tickets", "tasks", "linear"],
      params: {},
      example: {},
      run: async (_args, { env }) => {
        // Call Linear GraphQL API using env.LINEAR_API_KEY
        return [];
      },
    },
  ],
};
```

Register `linearProvider` in `src/index.ts`, run `npx wrangler secret put LINEAR_API_KEY`, and deploy. Every connected AI client discovers `linear.list_issues` automatically via `cap_search`.

## 2. Add Skills Over MCP

Upload any markdown playbook to live R2 at `skills/<name>/SKILL.md`:

```sh
npx wrangler r2 object put my-agent-workspace/skills/code-review/SKILL.md --file ./SKILL.md --remote
```

- Clients with MCP Prompts support see `skill:code-review` via `prompts/list` and `prompts/get`.
- All other clients (including mobile apps) see it in `workspace_orient` and load it via `cap_run("files.read_skill", { name: "code-review" })`.

## 3. Build a Private Stack on Top (Memory, Wiki, Remote Compute)

Import `createWorkspaceWorker` directly into a separate private Worker repo by pinned Git commit so you inherit every upstream security fix with zero forked code:

```json
{
  "dependencies": {
    "@taktekhq/workspaces": "github:taktekhq/workspaces#<commit-sha>"
  }
}
```

```ts
import { createWorkspaceWorker } from "@taktekhq/workspaces";
import { filesProvider, githubProvider, cloudflareProvider, stripeProvider } from "@taktekhq/workspaces/providers";

export default createWorkspaceWorker({
  providers: [filesProvider, githubProvider, cloudflareProvider, stripeProvider],
  orientLoader: async (env, actionSummary) => {
    // Load your own Git-synced wiki/AGENTS.md from R2 + append actionSummary
    return actionSummary;
  },
  extraTools: [
    // Add your own private memory search, wiki note writer, or remote job queue tool
  ],
});
```
