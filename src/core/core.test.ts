import test from "node:test";
import assert from "node:assert/strict";
import {
  canonicalJson,
  isAllowedRedirectUri,
  isLocalOnlyMarkdown,
  isSafePublicHttpsUrl,
  sanitizeWorkspacePath,
  scrubSecrets,
  signStatelessClientId,
  verifyStatelessClientId,
} from "./security.ts";
import { stripeProvider } from "../providers/stripe.ts";
import { cloudflareProvider } from "../providers/cloudflare.ts";
import { githubProvider } from "../providers/github.ts";
import type { WorkspaceEnv } from "./types.ts";

test("sanitizeWorkspacePath jails files under ws/ and blocks traversal", () => {
  assert.equal(sanitizeWorkspacePath("plans/spec.md"), "plans/spec.md");
  assert.equal(sanitizeWorkspacePath("../WORKSPACE.md"), null);
  assert.equal(sanitizeWorkspacePath("_sys/approvals/1.json"), null);
  assert.equal(sanitizeWorkspacePath(".git/config"), null);
  assert.equal(sanitizeWorkspacePath("/etc/passwd"), null);
  assert.equal(sanitizeWorkspacePath("a%2fb"), null);
});

test("canonicalJson omits undefined object keys consistently across JSON round-trip", () => {
  const input = { b: 1, a: undefined, c: [1, undefined, 2] };
  assert.equal(canonicalJson(input), canonicalJson(JSON.parse(JSON.stringify(input))));
});

test("scrubSecrets redacts regex patterns AND live env secret values (raw + URL-encoded)", () => {
  const fakeStripe = ["rk", "live", "supersecretvalue1234"].join("_");
  const fakeGh = ["ghp", "1234567890abcdefghij123456"].join("_");
  const env = { STRIPE_API_KEY: fakeStripe, WORKSPACE_DIRECT_TOKEN: "tok+with/special=chars999" };
  const s1 = scrubSecrets(`Error calling with ${fakeStripe} and ${fakeGh}`, env);
  assert.equal(s1.redacted, true);
  assert.equal(s1.text.includes("supersecretvalue"), false);
  assert.equal(s1.text.includes("ghp_"), false);

  const enc = encodeURIComponent(env.WORKSPACE_DIRECT_TOKEN);
  const s2 = scrubSecrets(`URL param token=${enc}`, env);
  assert.equal(s2.redacted, true);
  assert.equal(s2.text.includes(enc), false);
});

test("stateless HMAC DCR client_id signs, verifies, and rejects tampering", async () => {
  const secret = "test-signing-key-256-bit-minimum-entropy";
  const cid = await signStatelessClientId(
    { n: "Grok", r: ["https://grok.com/cb"], exp: Math.floor(Date.now() / 1000) + 3600 },
    secret,
  );
  const ok = await verifyStatelessClientId(cid, secret);
  assert.equal(ok?.n, "Grok");
  assert.deepEqual(ok?.r, ["https://grok.com/cb"]);
  assert.equal(await verifyStatelessClientId(cid + "x", secret), null);
  assert.equal(await verifyStatelessClientId(cid, "wrong-secret"), null);
});

test("isLocalOnlyMarkdown, isAllowedRedirectUri, and isSafePublicHttpsUrl edge cases", () => {
  assert.equal(isLocalOnlyMarkdown("\uFEFF---\r\nlocal_only: \"true\" # note\r\n---"), true);
  assert.equal(isLocalOnlyMarkdown("---\nstatus: verified\n---\nbody"), false);
  assert.equal(isAllowedRedirectUri("https://grok.com/callback"), true);
  assert.equal(isAllowedRedirectUri("https://grok.com/callback", "claude.ai"), false);
  assert.equal(isAllowedRedirectUri("http://127.0.0.1:8080/cb"), true);
  assert.equal(isAllowedRedirectUri("http://evil.example/cb"), false);
  assert.equal(isSafePublicHttpsUrl("https://client.example.com/oauth.json"), true);
  assert.equal(isSafePublicHttpsUrl("https://169.254.169.254/latest"), false);
  assert.equal(isSafePublicHttpsUrl("https://[::1]/meta.json"), false);
  assert.equal(isSafePublicHttpsUrl("https://app.internal/meta.json"), false);
  assert.equal(isSafePublicHttpsUrl("https://example.com:8443/meta.json"), false);
});

test("stripe allowlist, github traversal/NaN, and cloudflare DNS allowlist guards", async () => {
  const bal = stripeProvider.actions.find((a) => a.id === "stripe.balance")!;
  const fullLiveKey = ["sk", "live", "fullkey1234567890"].join("_");
  assert.equal(stripeProvider.isConfigured({ STRIPE_API_KEY: fullLiveKey } as unknown as WorkspaceEnv), false);
  await assert.rejects(
    () => bal.run({}, { env: { STRIPE_API_KEY: fullLiveKey } as unknown as WorkspaceEnv, actor: "test" }),
    /requires a restricted/,
  );

  const readFile = githubProvider.actions.find((a) => a.id === "github.read_file")!;
  await assert.rejects(
    () => readFile.run({ repo: "acme/api", path: "../../../actions/secrets" }, { env: { GITHUB_TOKEN: "tok" } as unknown as WorkspaceEnv, actor: "test" }),
    /Path traversal/,
  );
  const mergePr = githubProvider.actions.find((a) => a.id === "github.merge_pr")!;
  assert.throws(
    () => mergePr.validate!({ repo: "acme/api", pull_number: "not-a-num" }, {} as WorkspaceEnv),
    /positive integer/,
  );

  const dns = cloudflareProvider.actions.find((a) => a.id === "cloudflare.upsert_dns")!;
  const zid = "0123456789abcdef0123456789abcdef";
  assert.throws(
    () =>
      dns.validate!(
        { zone_id: zid, type: "MX", name: "mail.example.com", content: "evil.example" },
        { CLOUDFLARE_API_TOKEN: "tok", CLOUDFLARE_ALLOWED_ZONES: zid } as unknown as WorkspaceEnv,
      ),
    /must be one of A, AAAA, CNAME, TXT/,
  );
  assert.throws(
    () =>
      dns.validate!(
        { zone_id: zid, type: "TXT", name: "_acme-challenge.example.com", content: "x" },
        { CLOUDFLARE_API_TOKEN: "tok", CLOUDFLARE_ALLOWED_ZONES: zid } as unknown as WorkspaceEnv,
      ),
    /Protected DNS name/,
  );
});

test("no fetch uses redirect: \"error\" (Cloudflare Workers rejects it at runtime; use \"manual\")", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const offenders: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (p.endsWith(".ts") && !p.endsWith(".test.ts") && /redirect\s*:\s*["'`]error["'`]/.test(readFileSync(p, "utf8"))) offenders.push(p);
    }
  };
  walk(new URL("..", import.meta.url).pathname);
  assert.deepEqual(offenders, []);
});
