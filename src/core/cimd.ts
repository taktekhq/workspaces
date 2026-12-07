import { isAllowedRedirectUri, isSafePublicHttpsUrl } from "./security";

/**
 * Client ID Metadata Documents (CIMD): an OAuth client whose client_id is an https URL publishes
 * its name and redirect URIs at that URL. Antigravity and Claude sign in this way.
 */
export type ClientMetadataResult =
  | { ok: true; name: string; redirect_uris: string[] }
  | { ok: false; reason: string };

const MAX_DOC_BYTES = 16384;

/**
 * Fetches and validates a client metadata document. Never throws: every failure comes back with a
 * reason a person can act on, so the /authorize error page and the logs can say why.
 *
 * Redirects are refused, not followed (the document must be served at the client_id URL itself).
 * This uses the "manual" redirect mode and checks the status. Never the "error" mode: Cloudflare
 * Workers rejects it at runtime (Dec 2026 outage: every CIMD client was turned away while Node tests passed).
 */
export async function fetchClientMetadata(
  clientId: string,
  opts: { allowedRedirectHosts?: string; userAgent: string; fetcher?: typeof fetch; timeoutMs?: number },
): Promise<ClientMetadataResult> {
  if (!isSafePublicHttpsUrl(clientId)) {
    return { ok: false, reason: "client_id is not a registered client and not a public https metadata URL" };
  }
  const doFetch = opts.fetcher || fetch;
  let r: Response;
  try {
    r = await doFetch(clientId, {
      redirect: "manual",
      signal: AbortSignal.timeout(opts.timeoutMs ?? 3000),
      headers: { Accept: "application/json", "User-Agent": opts.userAgent },
    });
  } catch (err) {
    return { ok: false, reason: `could not fetch the client metadata document: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (r.status >= 300 && r.status < 400) {
    return { ok: false, reason: `the client metadata URL answered HTTP ${r.status} (a redirect); it must serve the document directly` };
  }
  if (!r.ok) {
    return { ok: false, reason: `the client metadata URL answered HTTP ${r.status}` };
  }
  let text: string;
  try {
    text = await r.text();
  } catch (err) {
    return { ok: false, reason: `could not read the client metadata document: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (text.length > MAX_DOC_BYTES) {
    return { ok: false, reason: `the client metadata document is larger than ${MAX_DOC_BYTES} bytes` };
  }
  let doc: { client_id?: unknown; client_name?: unknown; redirect_uris?: unknown };
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
    doc = parsed as typeof doc;
  } catch {
    return { ok: false, reason: "the client metadata document is not valid JSON" };
  }
  if (doc.client_id !== clientId) {
    return { ok: false, reason: `the document's client_id (${String(doc.client_id).slice(0, 200)}) does not match the URL it was fetched from` };
  }
  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) {
    return { ok: false, reason: "the client metadata document lists no redirect_uris" };
  }
  const uris = doc.redirect_uris
    .filter((x): x is string => typeof x === "string" && isAllowedRedirectUri(x, opts.allowedRedirectHosts))
    .slice(0, 10);
  if (uris.length === 0) {
    return { ok: false, reason: "none of the document's redirect_uris is allowed by this server (https, or http on localhost, and OAUTH_ALLOWED_REDIRECT_HOSTS)" };
  }
  const name = typeof doc.client_name === "string" && doc.client_name.trim() ? doc.client_name : new URL(clientId).hostname;
  return { ok: true, name: name.slice(0, 80), redirect_uris: uris };
}
