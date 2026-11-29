import test from "node:test";
import assert from "node:assert/strict";
import {
  isAllowedRedirectUri,
  isLocalOnlyMarkdown,
  sanitizeWorkspacePath,
  scrubSecrets,
  signStatelessClientId,
  verifyStatelessClientId,
} from "./security.ts";
import { stripeProvider } from "../providers/stripe.ts";
import { cloudflareProvider } from "../providers/cloudflare.ts";
import type { WorkspaceEnv } from "./types.ts";

test("sanitizeWorkspacePath jails files under ws/ and blocks traversal", () => {
  assert.equal(sanitizeWorkspacePath("plans/spec.md"), "plans/spec.md");
  assert.equal(sanitizeWorkspacePath("../WORKSPACE.md"), null);
  assert.equal(sanitizeWorkspacePath("_sys/approvals/1.json"), null);
  assert.equal(sanitizeWorkspacePath(".git/config"), null);
  assert.equal(sanitizeWorkspacePath("/etc/passwd"), null);
  assert.equal(sanitizeWorkspacePath("a%2fb"), null);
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

test("isLocalOnlyMarkdown and isAllowedRedirectUri edge cases", () => {
  assert.equal(isLocalOnlyMarkdown("\uFEFF---\r\nlocal_only: \"true\" # note\r\n---"), true);
  assert.equal(isLocalOnlyMarkdown("---\nstatus: verified\n---\nbody"), false);
  assert.equal(isAllowedRedirectUri("https://grok.com/callback"), true);
  assert.equal(isAllowedRedirectUri("http://127.0.0.1:8080/cb"), true);
  assert.equal(isAllowedRedirectUri("http://evil.example/cb"), false);
  assert.equal(isAllowedRedirectUri("javascript:alert(1)"), false);
});

test("stripe provider refuses full sk_live_ key and cloudflare refuses unallowlisted zone", async () => {
  const bal = stripeProvider.actions.find((a) => a.id === "stripe.balance")!;
  const fullLiveKey = ["sk", "live", "fullkey1234567890"].join("_");
  await assert.rejects(
    () => bal.run({}, { env: { STRIPE_API_KEY: fullLiveKey } as unknown as WorkspaceEnv, actor: "test" }),
    /Refusing full sk_live_/,
  );

  const dns = cloudflareProvider.actions.find((a) => a.id === "cloudflare.upsert_dns")!;
  await assert.rejects(
    () =>
      dns.run(
        { zone_id: "zone-unlisted", type: "CNAME", name: "a.example.com", content: "b.example.com" },
        { env: { CLOUDFLARE_API_TOKEN: "tok", CLOUDFLARE_ALLOWED_ZONES: "zone-ok" } as unknown as WorkspaceEnv, actor: "test" },
      ),
    /CLOUDFLARE_ALLOWED_ZONES/,
  );
});
