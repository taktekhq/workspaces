#!/usr/bin/env node
// End-to-end OAuth test for a workspaces Worker, run inside workerd (the real Cloudflare Workers runtime)
// with the compatibility date and flags from your wrangler config.
//
// Why: workerd and Node differ. In Dec 2026 a `fetch(..., { redirect: "error" })` passed every Node test,
// then threw in production because Workers only allows "error" behind the `fetch_redirect_error` flag.
// Every client that signs in with a client_id metadata URL (Antigravity, Claude) was turned away.
// This test signs in as those clients, end to end, in the same runtime production uses.
//
// Usage (from the Worker's folder):
//   node --test-reporter=spec node_modules/@taktekhq/workspaces/scripts/oauth-e2e.mjs --config wrangler.jsonc
//   npm run e2e                                                     (inside this repo)
// Options:
//   --config <file>     wrangler config to read (default wrangler.jsonc, else wrangler.example.jsonc)
//   --entry <file>      Worker entry (default: "main" from the config)
//   --live-metadata     fetch the real client metadata documents instead of the copies below,
//                       to check that each client still publishes what the server accepts
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { webcrypto as crypto, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";

const { values: opts } = parseArgs({
  options: {
    config: { type: "string" },
    entry: { type: "string" },
    "live-metadata": { type: "boolean", default: false },
  },
});

const cwd = process.cwd();
const fromCwd = createRequire(path.join(cwd, "package.json"));
const wranglerPath = fromCwd.resolve("wrangler");
const fromWrangler = createRequire(wranglerPath);
const wranglerMod = await import(wranglerPath);
const readConfig = wranglerMod.unstable_readConfig || wranglerMod.default?.unstable_readConfig;
const { Miniflare } = await import(fromWrangler.resolve("miniflare"));
const esbuild = await import(fromWrangler.resolve("esbuild"));

// Default: the deployed config (wrangler.jsonc), or the template when there is none yet.
const configPath = path.resolve(
  cwd,
  opts.config || (!existsSync(path.join(cwd, "wrangler.jsonc")) && existsSync(path.join(cwd, "wrangler.example.jsonc")) ? "wrangler.example.jsonc" : "wrangler.jsonc"),
);
const config = readConfig({ config: configPath }, { hideWarnings: true });
const entry = opts.entry ? path.resolve(cwd, opts.entry) : path.resolve(path.dirname(configPath), config.main);

// Real clients that sign in with a client_id metadata document (CIMD), copied from what each one
// published on 7 Dec 2026. --live-metadata checks them against the live documents instead.
const KNOWN_CIMD_CLIENTS = [
  {
    client_id: "https://antigravity.google/oauth/client-metadata.json",
    redirect_uri: "https://antigravity.google/oauth-callback",
    doc: {
      client_id: "https://antigravity.google/oauth/client-metadata.json",
      client_name: "Google Antigravity",
      client_uri: "https://antigravity.google",
      redirect_uris: ["https://antigravity.google/oauth-callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
  },
  {
    client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata",
    redirect_uri: "https://claude.ai/api/mcp/auth_callback",
    doc: {
      client_id: "https://claude.ai/oauth/mcp-oauth-client-metadata",
      client_name: "Claude",
      client_uri: "https://claude.ai",
      redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
  },
];

// Documents that must be refused, each with the words the error page has to show.
const BAD_CIMD = {
  "https://redirects.example.com/client.json": { status: 302, location: "https://elsewhere.example.com/client.json", expect: /HTTP 302 \(a redirect\)/ },
  "https://missing.example.com/client.json": { status: 404, expect: /answered HTTP 404/ },
  "https://wrong-id.example.com/client.json": {
    status: 200,
    doc: { client_id: "https://someone-else.example.com/client.json", redirect_uris: ["https://wrong-id.example.com/cb"] },
    expect: /does not match the URL/,
  },
  "https://not-json.example.com/client.json": { status: 200, raw: "<html>hello</html>", expect: /not valid JSON/ },
};

const TEAM = "e2e-team.cloudflareaccess.com";
const AUD = "e2e-access-aud";
const EMAIL = "owner@example.com";
const issuer = String(config.vars?.ISSUER || "https://workspace.example.com").replace(/\/+$/, "");

const b64url = (buf) => Buffer.from(buf).toString("base64url");
const keyPair = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
const publicJwk = { ...(await crypto.subtle.exportKey("jwk", keyPair.publicKey)), kid: "e2e-kid", alg: "RS256", use: "sig" };

async function accessJwt() {
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: "RS256", kid: "e2e-kid", typ: "JWT" }));
  const body = b64url(JSON.stringify({ aud: [AUD], email: EMAIL, exp: now + 600, iat: now, nbf: now, iss: `https://${TEAM}` }));
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keyPair.privateKey, new TextEncoder().encode(`${head}.${body}`));
  return `${head}.${body}.${b64url(sig)}`;
}

const unexpectedOutbound = [];
const metadataFetched = new Set();
async function outbound(request) {
  const url = new URL(request.url);
  if (url.hostname === TEAM && url.pathname === "/cdn-cgi/access/certs") {
    return Response.json({ keys: [publicJwk] });
  }
  const known = KNOWN_CIMD_CLIENTS.find((c) => c.client_id === request.url);
  if (known) {
    metadataFetched.add(known.client_id);
    if (opts["live-metadata"]) return fetch(request.url, { headers: { Accept: "application/json" }, redirect: "manual" });
    return Response.json(known.doc);
  }
  const bad = BAD_CIMD[request.url];
  if (bad) {
    if (bad.location) return new Response(null, { status: bad.status, headers: { Location: bad.location } });
    if (bad.raw) return new Response(bad.raw, { status: bad.status, headers: { "Content-Type": "text/html" } });
    return bad.doc ? Response.json(bad.doc, { status: bad.status }) : new Response("not found", { status: bad.status });
  }
  unexpectedOutbound.push(request.url);
  return new Response("unexpected outbound request in oauth-e2e", { status: 599 });
}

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

const vars = {
  ...(config.vars || {}),
  AUTH_MODE: "access",
  ISSUER: issuer,
  ACCESS_TEAM_DOMAIN: TEAM,
  ACCESS_AUD: AUD,
  ACCESS_ALLOWED_EMAILS: EMAIL,
  OAUTH_SIGNING_KEY: randomBytes(32).toString("hex"),
};
const names = (list) => (list || []).map((b) => b.binding);
const script = built.outputFiles[0].text;
const flags = config.compatibility_flags || [];

// Miniflare 5 (wrangler 4.169+) takes { workers: [{ config, dev }] }; Miniflare 4 took flat options.
// Try the new shape, fall back to the old one, so a wrangler upgrade does not silently skip this test.
function newShape() {
  const env = {};
  for (const [k, v] of Object.entries(vars)) env[k] = typeof v === "string" ? { type: "text", value: v } : { type: "json", value: v };
  for (const n of names(config.kv_namespaces)) env[n] = { type: "kv" };
  for (const n of names(config.r2_buckets)) env[n] = { type: "r2" };
  for (const n of names(config.d1_databases)) env[n] = { type: "d1" };
  return {
    workers: [
      {
        config: {
          name: "oauth-e2e",
          compatibilityDate: config.compatibility_date,
          compatibilityFlags: flags,
          manifest: { mainModule: "index.js", modules: { "index.js": { type: "esm", contents: script } } },
          env,
        },
        dev: { outboundService: { type: "fetcher", handler: outbound } },
      },
    ],
  };
}
function oldShape() {
  return {
    modules: true,
    script,
    compatibilityDate: config.compatibility_date,
    compatibilityFlags: flags,
    bindings: vars,
    kvNamespaces: names(config.kv_namespaces),
    r2Buckets: names(config.r2_buckets),
    d1Databases: names(config.d1_databases),
    outboundService: outbound,
  };
}
let mf;
try {
  mf = new Miniflare(newShape());
} catch (err) {
  if (err?.code !== "ERR_VALIDATION") throw err;
  mf = new Miniflare(oldShape());
}

test.after(() => mf.dispose());

console.log(
  `oauth-e2e: ${path.relative(cwd, entry)} in workerd, compatibility_date ${config.compatibility_date}, flags [${(config.compatibility_flags || []).join(", ")}]`,
);

async function pkce() {
  const verifier = b64url(randomBytes(48));
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  return { verifier, challenge };
}

function authorizeUrl(clientId, redirectUri, challenge, state) {
  const u = new URL(`${issuer}/authorize`);
  u.search = new URLSearchParams({
    client_id: clientId,
    code_challenge: challenge,
    code_challenge_method: "S256",
    redirect_uri: redirectUri,
    resource: `${issuer}/mcp`,
    response_type: "code",
    scope: "workspace",
    state,
  }).toString();
  return u.toString();
}

async function signIn(clientId, redirectUri, label) {
  const { verifier, challenge } = await pkce();
  const state = b64url(randomBytes(12));
  const jwt = await accessJwt();

  const consent = await mf.dispatchFetch(authorizeUrl(clientId, redirectUri, challenge, state), {
    headers: { "Cf-Access-Jwt-Assertion": jwt },
  });
  const consentBody = await consent.text();
  assert.equal(consent.status, 200, `${label}: GET /authorize should show the consent page, got ${consent.status}: ${consentBody.slice(0, 300)}`);
  const csrf = consentBody.match(/name="csrf" value="([^"]+)"/)?.[1];
  assert.ok(csrf, `${label}: consent page has no csrf field`);

  const approve = await mf.dispatchFetch(`${issuer}/authorize`, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Cf-Access-Jwt-Assertion": jwt,
      Origin: new URL(issuer).origin,
      "Sec-Fetch-Site": "same-origin",
      Cookie: `ws_oauth_csrf=${csrf}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ csrf }).toString(),
  });
  await approve.arrayBuffer();
  assert.equal(approve.status, 302, `${label}: approving should redirect back to the client, got ${approve.status}`);
  const back = new URL(approve.headers.get("Location"));
  assert.equal(`${back.origin}${back.pathname}`, redirectUri, `${label}: redirected to the wrong place`);
  assert.equal(back.searchParams.get("state"), state, `${label}: state not returned`);
  const code = back.searchParams.get("code");
  assert.ok(code, `${label}: no code in the redirect`);

  const tokenResp = await mf.dispatchFetch(`${issuer}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      redirect_uri: redirectUri,
      client_id: clientId,
      resource: `${issuer}/mcp`,
    }).toString(),
  });
  const tokens = await tokenResp.json();
  assert.equal(tokenResp.status, 200, `${label}: /token failed: ${JSON.stringify(tokens)}`);
  assert.ok(tokens.access_token && tokens.refresh_token, `${label}: /token returned no tokens`);
  return tokens;
}

async function mcp(token, method, id = 1) {
  const r = await mf.dispatchFetch(`${issuer}/mcp`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params: method === "initialize" ? { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "oauth-e2e", version: "1" } } : {} }),
  });
  const body = await r.json();
  assert.equal(r.status, 200, `MCP ${method} returned ${r.status}: ${JSON.stringify(body)}`);
  assert.ok(!body.error, `MCP ${method} error: ${JSON.stringify(body.error)}`);
  return body.result;
}

test("discovery advertises client_id metadata documents", async () => {
  const r = await mf.dispatchFetch(`${issuer}/.well-known/oauth-authorization-server`);
  const meta = await r.json();
  assert.equal(r.status, 200);
  assert.equal(meta.client_id_metadata_document_supported, true);
  assert.equal(meta.authorization_endpoint, `${issuer}/authorize`);
});

for (const client of KNOWN_CIMD_CLIENTS) {
  test(`${client.doc.client_name} signs in with its metadata URL and uses MCP`, async () => {
    const tokens = await signIn(client.client_id, client.redirect_uri, client.doc.client_name);
    // A built-in fallback copy must not hide a broken fetch: the server has to have downloaded the document.
    assert.ok(metadataFetched.has(client.client_id), `${client.doc.client_name}: the server never fetched ${client.client_id}`);
    const init = await mcp(tokens.access_token, "initialize");
    assert.ok(init.serverInfo?.name, "initialize returned no serverInfo");
    const tools = await mcp(tokens.access_token, "tools/list", 2);
    assert.ok(Array.isArray(tools.tools) && tools.tools.length > 0, "tools/list returned no tools");

    const refreshed = await mf.dispatchFetch(`${issuer}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.client_id }).toString(),
    });
    const next = await refreshed.json();
    assert.equal(refreshed.status, 200, `refresh failed: ${JSON.stringify(next)}`);
    await mcp(next.access_token, "ping", 3);
  });
}

test("a client registered with dynamic client registration signs in", async () => {
  const redirectUri = "http://127.0.0.1:33418/callback";
  const reg = await mf.dispatchFetch(`${issuer}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_name: "DCR e2e client", redirect_uris: [redirectUri] }),
  });
  const client = await reg.json();
  assert.equal(reg.status, 201, `/register failed: ${JSON.stringify(client)}`);
  const tokens = await signIn(client.client_id, redirectUri, "DCR client");
  await mcp(tokens.access_token, "initialize");
});

for (const [clientId, bad] of Object.entries(BAD_CIMD)) {
  test(`a bad metadata document is refused with its reason (${new URL(clientId).hostname})`, async () => {
    const { challenge } = await pkce();
    const r = await mf.dispatchFetch(authorizeUrl(clientId, `https://${new URL(clientId).hostname}/cb`, challenge, "s"), {
      headers: { "Cf-Access-Jwt-Assertion": await accessJwt() },
    });
    const body = await r.text();
    assert.equal(r.status, 400, `expected 400, got ${r.status}`);
    assert.match(body, bad.expect, `the error page should say why: ${body}`);
  });
}

test("a redirect_uri the client did not publish is refused", async () => {
  const client = KNOWN_CIMD_CLIENTS[0];
  const { challenge } = await pkce();
  const r = await mf.dispatchFetch(authorizeUrl(client.client_id, "https://attacker.example.com/cb", challenge, "s"), {
    headers: { "Cf-Access-Jwt-Assertion": await accessJwt() },
  });
  const body = await r.text();
  assert.equal(r.status, 400);
  assert.match(body, /redirect_uri is not one the client registered or published/);
});

test("no unexpected outbound requests", () => {
  assert.deepEqual(unexpectedOutbound, []);
});
