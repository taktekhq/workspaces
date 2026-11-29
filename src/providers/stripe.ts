import type { WorkspaceEnv, WorkspaceProvider } from "../core/types";

const SAFE_STRIPE_KEY_RE = /^(rk_(?:live|test)_|sk_test_)/;

function isSafeStripeKey(env: WorkspaceEnv): boolean {
  const key = (env.STRIPE_API_KEY || "").trim();
  if (!key) return false;
  return SAFE_STRIPE_KEY_RE.test(key) || env.ALLOW_FULL_STRIPE_KEY === "true";
}

function assertSafeStripeKey(env: WorkspaceEnv): string {
  const key = (env.STRIPE_API_KEY || "").trim();
  if (!key) throw new Error("STRIPE_API_KEY is not configured");
  if (!SAFE_STRIPE_KEY_RE.test(key) && env.ALLOW_FULL_STRIPE_KEY !== "true") {
    throw new Error("Stripe read-only provider requires a restricted rk_live_/rk_test_ or sk_test_ key");
  }
  return key;
}

function clampLimit(raw: unknown, def: number, max: number): number {
  const n = Number(raw);
  return Number.isFinite(n) ? Math.min(max, Math.max(1, Math.trunc(n))) : def;
}

async function stripeGet(env: WorkspaceEnv, path: string): Promise<unknown> {
  const key = assertSafeStripeKey(env);
  const r = await fetch(`https://api.stripe.com/v1${path}`, {
    headers: { Authorization: `Bearer ${key}`, "User-Agent": "taktek-workspaces/1.0" },
  });
  if (!r.ok) throw new Error(`Stripe API HTTP ${r.status}`);
  return r.json();
}

export const stripeProvider: WorkspaceProvider = {
  id: "stripe",
  name: "Stripe (Read-Only)",
  description: "Read Stripe balance, recent payments, customers, and payment links using a restricted rk_ or sk_test_ key.",
  isConfigured: (env) => isSafeStripeKey(env),
  actions: [
    {
      id: "stripe.balance",
      provider: "stripe",
      tier: "read",
      description: "Read available and pending Stripe account balances (minor currency units).",
      tags: ["money", "revenue", "balance", "stripe", "billing"],
      params: {},
      example: {},
      run: async (_args, { env }) => {
        const data = (await stripeGet(env, "/balance")) as {
          available: Array<{ amount: number; currency: string }>;
          pending: Array<{ amount: number; currency: string }>;
        };
        return {
          available: data.available.map((b) => ({ amount_minor: b.amount, currency: b.currency })),
          pending: data.pending.map((b) => ({ amount_minor: b.amount, currency: b.currency })),
        };
      },
    },
    {
      id: "stripe.list_payments",
      provider: "stripe",
      tier: "read",
      description: "List recent Stripe payment intents (max 25, amounts in minor currency units).",
      tags: ["payments", "charges", "sales", "revenue", "stripe"],
      params: { limit: { type: "number", description: "Number of records (1-25, default 10)" } },
      example: { limit: 10 },
      run: async (args, { env }) => {
        const limit = clampLimit(args.limit, 10, 25);
        const data = (await stripeGet(env, `/payment_intents?limit=${limit}`)) as {
          data: Array<{ id: string; amount: number; currency: string; status: string; created: number; description?: string }>;
        };
        return {
          untrusted_content: true,
          payments: data.data.map((p) => ({
            id: p.id,
            amount_minor: p.amount,
            currency: p.currency,
            status: p.status,
            created: new Date(p.created * 1000).toISOString(),
            description: p.description || "",
          })),
        };
      },
    },
    {
      id: "stripe.list_customers",
      provider: "stripe",
      tier: "read",
      description: "List recent Stripe customers (max 25).",
      tags: ["customers", "clients", "users", "stripe"],
      params: { limit: { type: "number", description: "Number of customers (1-25, default 10)" } },
      example: { limit: 10 },
      run: async (args, { env }) => {
        const limit = clampLimit(args.limit, 10, 25);
        const data = (await stripeGet(env, `/customers?limit=${limit}`)) as {
          data: Array<{ id: string; email?: string; name?: string; created: number }>;
        };
        return {
          untrusted_content: true,
          customers: data.data.map((c) => ({
            id: c.id,
            email: c.email || "",
            name: c.name || "",
            created: new Date(c.created * 1000).toISOString(),
          })),
        };
      },
    },
    {
      id: "stripe.list_payment_links",
      provider: "stripe",
      tier: "read",
      description: "List active Stripe payment links (max 25).",
      tags: ["checkout", "links", "products", "stripe"],
      params: { limit: { type: "number", description: "Number of links (1-25, default 10)" } },
      example: { limit: 10 },
      run: async (args, { env }) => {
        const limit = clampLimit(args.limit, 10, 25);
        const data = (await stripeGet(env, `/payment_links?active=true&limit=${limit}`)) as {
          data: Array<{ id: string; url: string; active: boolean }>;
        };
        return data.data.map((l) => ({ id: l.id, url: l.url, active: l.active }));
      },
    },
  ],
};
