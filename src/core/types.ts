export type PermissionTier = "read" | "draft" | "approve";

export interface ParamSpec {
  type: "string" | "number" | "boolean" | "object" | "array";
  required?: boolean;
  description: string;
}

export interface WorkspaceEnv {
  WORKSPACE_BUCKET: R2Bucket;
  WORKSPACE_KV: KVNamespace;
  AUTH_MODE?: string; // "cli_only" | "access"
  ISSUER?: string;
  ACCESS_TEAM_DOMAIN?: string;
  ACCESS_AUD?: string;
  APPROVE_ACCESS_AUD?: string;
  ACCESS_ALLOWED_EMAILS?: string;
  OAUTH_ALLOWED_REDIRECT_HOSTS?: string;
  WORKSPACE_DIRECT_TOKEN?: string;
  WORKSPACE_ADMIN_TOKEN?: string;
  OAUTH_SIGNING_KEY?: string;
  GITHUB_TOKEN?: string;
  GITHUB_DRAFT_REPOS?: string;
  CLOUDFLARE_API_TOKEN?: string;
  CLOUDFLARE_ACCOUNT_ID?: string;
  CLOUDFLARE_ALLOWED_ZONES?: string;
  STRIPE_API_KEY?: string;
  ALLOW_FULL_STRIPE_KEY?: string;
  [key: string]: unknown;
}

export interface ActionContext {
  env: WorkspaceEnv;
  actor: string;
}

export interface ActionDef {
  id: string;
  provider: string;
  tier: PermissionTier;
  description: string;
  tags?: string[];
  params: Record<string, ParamSpec>;
  example?: Record<string, unknown>;
  /** Optional dynamic tier override (for example, allowing draft writes only on allowlisted repos). */
  resolveTier?: (args: Record<string, unknown>, env: WorkspaceEnv) => PermissionTier;
  /** Optional input normalization (e.g. splitting owner/repo). */
  normalize?: (args: Record<string, unknown>) => Record<string, unknown>;
  /** Optional pre-flight validation run BEFORE creating Tier-3 approvals or executing. */
  validate?: (args: Record<string, unknown>, env: WorkspaceEnv) => void | Promise<void>;
  run: (args: Record<string, unknown>, ctx: ActionContext) => Promise<unknown>;
}

export interface WorkspaceProvider {
  id: string;
  name: string;
  description: string;
  isConfigured: (env: WorkspaceEnv) => boolean;
  actions: ActionDef[];
}

export interface ApprovalRecord {
  id: string;
  action: string;
  provider: string;
  args: Record<string, unknown>;
  args_sha256: string;
  actor: string;
  created_at: string;
  expires_at: number;
  status: "pending" | "approved" | "rejected" | "failed";
  decided_by?: string;
  decided_at?: string;
  result_summary?: string;
}

export interface AuditRecord {
  ts: string;
  actor: string;
  action: string;
  provider: string;
  tier: PermissionTier;
  status: "ok" | "pending_approval" | "approved_ok" | "rejected" | "error";
  summary: string;
}

export interface ExtraTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  handler: (args: Record<string, unknown>, env: WorkspaceEnv) => Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }>;
}

export interface WorkspaceConfig {
  serverName?: string;
  serverVersion?: string;
  providers: WorkspaceProvider[];
  extraTools?: ExtraTool[];
  allowedOrigins?: string[];
  /** Custom orientation loader (e.g. load WORKSPACE.md + project index from R2). */
  orientLoader?: (env: WorkspaceEnv, activeActionSummary: string) => Promise<string>;
  /** Optional extra route handler evaluated before default workspace routes (e.g. admin portal). */
  extraRoutes?: (
    req: Request,
    env: WorkspaceEnv,
    helpers: {
      callTool: (
        name: string,
        args: Record<string, unknown>,
        actor?: string,
      ) => Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }>;
      listActiveProviders: () => Array<{ id: string; name: string; configured: boolean; actions: number }>;
    },
  ) => Promise<Response | null>;
}
