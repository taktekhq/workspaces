export const SECRET_PATTERNS: RegExp[] = [
  /gh[pousr]_[A-Za-z0-9_]{20,}/gi,
  /github_pat_[A-Za-z0-9_]{20,}/gi,
  /sk_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /rk_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /whsec_[A-Za-z0-9]{16,}/g,
  /sk-[A-Za-z0-9_-]{20,}/g,
  /AIza[0-9A-Za-z_-]{30,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /ya29\.[A-Za-z0-9._-]{20,}/g,
  /1\/\/0[A-Za-z0-9_-]{25,}/g,
  /xox[baprs]-[A-Za-z0-9-]{20,}/gi,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  /Bearer\s+[A-Za-z0-9._+/=-]{20,}/gi,
  /AGE-SECRET-KEY-1[A-Z0-9]{20,}/g,
];

const SECRET_ENV_KEY_RE = /(TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL|AUTH)/i;

export function scrubSecrets(text: string, env?: Record<string, unknown>): { text: string; redacted: boolean } {
  let out = text;
  let redacted = false;
  for (const re of SECRET_PATTERNS) {
    re.lastIndex = 0;
    const next = out.replace(re, "[REDACTED]");
    if (next !== out) {
      redacted = true;
      out = next;
    }
  }
  if (env) {
    for (const [k, v] of Object.entries(env)) {
      if (typeof v !== "string" || v.length < 12 || !SECRET_ENV_KEY_RE.test(k)) continue;
      if (out.includes(v)) {
        out = out.split(v).join("[REDACTED]");
        redacted = true;
      }
      const enc = encodeURIComponent(v);
      if (enc !== v && enc.length >= 12 && out.includes(enc)) {
        out = out.split(enc).join("[REDACTED]");
        redacted = true;
      }
    }
  }
  return { text: out, redacted };
}

export function sanitizeWorkspacePath(raw: string): string | null {
  const p = raw.trim();
  if (!p || p.length > 200) return null;
  if (p.startsWith("/") || p.includes("..") || p.includes("\\") || p.includes("%") || /[\x00-\x1f]/.test(p)) {
    return null;
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(p)) {
    return null;
  }
  for (const seg of p.split("/")) {
    if (!seg || seg.startsWith(".") || seg.startsWith("_")) {
      return null;
    }
  }
  return p;
}

export function isLocalOnlyMarkdown(text: string): boolean {
  const norm = text.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  const m = norm.match(/^---[ \t]*\n([\s\S]*?)\n---[ \t]*(?:\n|$)/);
  if (!m) return false;
  return /^\s*local_only\s*:\s*["']?(?:true|yes)["']?\s*(?:#.*)?$/im.test(m[1]);
}

export function isAllowedRedirectUri(raw: string, allowedHostsCsv?: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password || parsed.hash) return false;
  const isLocal = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]";
  if (parsed.protocol === "http:") {
    if (!isLocal) return false;
  } else if (parsed.protocol !== "https:" || !parsed.hostname) {
    return false;
  }
  if (allowedHostsCsv && allowedHostsCsv.trim()) {
    const allowed = allowedHostsCsv
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const host = parsed.hostname.toLowerCase();
    if (!allowed.some((h) => host === h || host.endsWith(`.${h}`))) {
      return false;
    }
  }
  return true;
}

/**
 * Validates that a CIMD client_id URL is a public HTTPS endpoint (blocks IP literals, ports, userinfo, internal TLDs).
 */
export function isSafePublicHttpsUrl(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.protocol !== "https:") return false;
  if (u.port || u.username || u.password || u.hash) return false;
  if (!u.pathname || u.pathname === "/") return false;
  const h = u.hostname.toLowerCase();
  if (!h || !h.includes(".")) return false;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return false;
  if (h.startsWith("[") || h.includes(":")) return false; // IPv6 literal
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return false; // IPv4 literal
  return true;
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(input: string): Uint8Array {
  const pad = "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = (input + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Bytes(input: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(input: string): Promise<string> {
  return toBase64Url(await sha256Bytes(input));
}

export async function sha256Hex(input: string): Promise<string> {
  return Array.from(await sha256Bytes(input), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function constantTimeEquals(a: string, b: string): Promise<boolean> {
  if (!a || !b) return false;
  const da = await sha256Bytes(a);
  const db = await sha256Bytes(b);
  const subtle = crypto.subtle as unknown as { timingSafeEqual?: (x: ArrayBufferView, y: ArrayBufferView) => boolean };
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(da, db);
  }
  let diff = 0;
  for (let i = 0; i < da.length; i++) diff |= da[i] ^ db[i];
  return diff === 0;
}

export function randomToken(bytesLen = 24): string {
  const buf = new Uint8Array(bytesLen);
  crypto.getRandomValues(buf);
  return toBase64Url(buf);
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export interface StatelessClientPayload {
  n: string; // client_name
  r: string[]; // redirect_uris
  exp: number;
}

/**
 * Stateless HMAC-SHA256 signed OAuth 2.1 DCR client_id (0 KV writes on /register).
 */
export async function signStatelessClientId(payload: StatelessClientPayload, secret: string): Promise<string> {
  const body = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));
  return `dcr1.${body}.${toBase64Url(sig)}`;
}

export async function verifyStatelessClientId(clientId: string, secret: string): Promise<StatelessClientPayload | null> {
  if (!clientId.startsWith("dcr1.") || !secret) return null;
  const parts = clientId.split(".");
  if (parts.length !== 3) return null;
  try {
    const key = await importHmacKey(secret);
    const sig = fromBase64Url(parts[2]);
    const valid = await crypto.subtle.verify("HMAC", key, sig, new TextEncoder().encode(parts[1]));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[1]))) as StatelessClientPayload;
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    if (!Array.isArray(payload.r) || payload.r.length === 0) return null;
    return payload;
  } catch {
    return null;
  }
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function getCookie(req: Request, name: string): string | null {
  const raw = req.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) return part.slice(idx + 1).trim();
  }
  return null;
}

export function canonicalJson(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]";
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}
