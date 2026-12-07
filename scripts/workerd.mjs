// Start a Worker inside workerd (the Cloudflare Workers runtime) for tests, with the compatibility
// date, flags, vars and bindings from its wrangler config. Outbound fetches go to a handler you pass,
// so tests need no network and no Cloudflare account.
//
//   import { startWorkerd } from "@taktekhq/workspaces/testing";
//   const w = await startWorkerd({ vars: { MY_VAR: "x" }, outbound: (req) => new Response("mock") });
//   const res = await w.fetch("https://example.com/path");
//   const db = await w.d1("MY_DB");       // run setup SQL against a D1 binding
//   await w.dispose();
//
// Uses the wrangler, Miniflare and esbuild that the project already installs with wrangler.
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import path from "node:path";

/**
 * @param {object} [opts]
 * @param {string} [opts.cwd]        project folder (default process.cwd())
 * @param {string} [opts.config]     wrangler config (default wrangler.jsonc, else wrangler.example.jsonc)
 * @param {string} [opts.entry]      Worker entry (default "main" from the config)
 * @param {Record<string, unknown> | ((config: any) => Record<string, unknown>)} [opts.vars]
 *        vars and secrets that override the config's vars (or a function of the wrangler config that returns them)
 * @param {(req: Request) => Response | Promise<Response>} [opts.outbound]  answers the Worker's outbound fetches
 */
export async function startWorkerd(opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const fromCwd = createRequire(path.join(cwd, "package.json"));
  const wranglerPath = fromCwd.resolve("wrangler");
  const fromWrangler = createRequire(wranglerPath);
  const wranglerMod = await import(wranglerPath);
  const readConfig = wranglerMod.unstable_readConfig || wranglerMod.default?.unstable_readConfig;
  const { Miniflare } = await import(fromWrangler.resolve("miniflare"));
  const esbuild = await import(fromWrangler.resolve("esbuild"));

  const configPath = path.resolve(
    cwd,
    opts.config ||
      (!existsSync(path.join(cwd, "wrangler.jsonc")) && existsSync(path.join(cwd, "wrangler.example.jsonc"))
        ? "wrangler.example.jsonc"
        : "wrangler.jsonc"),
  );
  const config = readConfig({ config: configPath }, { hideWarnings: true });
  const entry = opts.entry ? path.resolve(cwd, opts.entry) : path.resolve(path.dirname(configPath), config.main);

  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    conditions: ["workerd", "worker", "browser"],
    mainFields: ["browser", "module", "main"],
    external: ["cloudflare:*", "node:*"],
    logLevel: "silent",
  });
  const script = built.outputFiles[0].text;
  const flags = config.compatibility_flags || [];
  const extra = typeof opts.vars === "function" ? opts.vars(config) : opts.vars;
  const vars = { ...(config.vars || {}), ...(extra || {}) };
  const outbound =
    opts.outbound ||
    ((req) => new Response(`no outbound handler for ${req.url}`, { status: 599 }));
  const names = (list) => (list || []).map((b) => b.binding);

  // Miniflare 5 (wrangler 4.169+) takes { workers: [{ config, dev }] }; Miniflare 4 took flat options.
  // Try the new shape, then the old one, so a wrangler upgrade does not silently break tests.
  const newShape = () => {
    const env = {};
    for (const [k, v] of Object.entries(vars)) env[k] = typeof v === "string" ? { type: "text", value: v } : { type: "json", value: v };
    for (const n of names(config.kv_namespaces)) env[n] = { type: "kv" };
    for (const n of names(config.r2_buckets)) env[n] = { type: "r2" };
    for (const n of names(config.d1_databases)) env[n] = { type: "d1" };
    return {
      workers: [
        {
          config: {
            name: "workerd-test",
            compatibilityDate: config.compatibility_date,
            compatibilityFlags: flags,
            manifest: { mainModule: "index.js", modules: { "index.js": { type: "esm", contents: script } } },
            env,
          },
          dev: { outboundService: { type: "fetcher", handler: outbound } },
        },
      ],
    };
  };
  const oldShape = () => ({
    modules: true,
    script,
    compatibilityDate: config.compatibility_date,
    compatibilityFlags: flags,
    bindings: vars,
    kvNamespaces: names(config.kv_namespaces),
    r2Buckets: names(config.r2_buckets),
    d1Databases: names(config.d1_databases),
    outboundService: outbound,
  });
  let mf;
  try {
    mf = new Miniflare(newShape());
  } catch (err) {
    if (err?.code !== "ERR_VALIDATION") throw err;
    mf = new Miniflare(oldShape());
  }

  return {
    mf,
    config,
    configPath,
    entry,
    fetch: (url, init) => mf.dispatchFetch(url, init),
    d1: (binding) => mf.getD1Database(binding),
    dispose: () => mf.dispose(),
  };
}
