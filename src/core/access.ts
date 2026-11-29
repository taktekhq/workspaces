import { fromBase64Url, getCookie } from "./security";

interface JwtHeader {
  alg?: string;
  kid?: string;
}

interface AccessPayload {
  aud?: string | string[];
  email?: string;
  exp?: number;
  nbf?: number;
  iss?: string;
}

interface JwkKey extends JsonWebKey {
  kid?: string;
}

let lastBypassMs = 0;

async function fetchJwks(teamDomain: string, bypassCache = false): Promise<JwkKey[]> {
  const qs = bypassCache ? `?_t=${Date.now()}` : "";
  const resp = await fetch(`https://${teamDomain}/cdn-cgi/access/certs${qs}`, {
    cf: bypassCache ? { cacheTtl: 0, cacheEverything: false } : { cacheTtl: 3600, cacheEverything: true },
  });
  if (!resp.ok) throw new Error(`JWKS HTTP ${resp.status}`);
  const body = (await resp.json()) as { keys?: JwkKey[] };
  return Array.isArray(body.keys) ? body.keys : [];
}

/**
 * Cryptographically verifies Cloudflare Zero Trust Access JWT (RS256) against team JWKS,
 * retrying without cache at most once per 60s on kid miss so key rotations work without DoS risk.
 */
export async function verifyAccessJwt(
  req: Request,
  teamDomain: string,
  expectedAud: string,
  allowedEmailsCsv: string,
): Promise<{ ok: true; email: string } | { ok: false }> {
  const allowed = allowedEmailsCsv
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  if (!teamDomain || !expectedAud || allowed.length === 0) return { ok: false };

  const token = req.headers.get("Cf-Access-Jwt-Assertion") || getCookie(req, "CF_Authorization");
  if (!token) return { ok: false };
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false };

  let header: JwtHeader;
  let payload: AccessPayload;
  let sig: Uint8Array;
  try {
    header = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0]))) as JwtHeader;
    payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[1]))) as AccessPayload;
    sig = fromBase64Url(parts[2]);
  } catch {
    return { ok: false };
  }
  if (header.alg !== "RS256" || !header.kid) return { ok: false };

  let keys: JwkKey[];
  try {
    keys = await fetchJwks(teamDomain, false);
  } catch {
    return { ok: false };
  }
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk && Date.now() - lastBypassMs > 60_000) {
    lastBypassMs = Date.now();
    try {
      keys = await fetchJwks(teamDomain, true);
      jwk = keys.find((k) => k.kid === header.kid);
    } catch {
      return { ok: false };
    }
  }
  if (!jwk || jwk.kty !== "RSA" || (jwk.alg && jwk.alg !== "RS256")) return { ok: false };

  try {
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
    if (!valid) return { ok: false };
  } catch {
    return { ok: false };
  }

  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp <= now) return { ok: false };
  if (payload.nbf && payload.nbf > now + 60) return { ok: false };
  if (payload.iss !== `https://${teamDomain}`) return { ok: false };
  const auds = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  if (!auds.includes(expectedAud)) return { ok: false };

  const email = (payload.email || "").trim().toLowerCase();
  if (!email || !allowed.includes(email)) return { ok: false };
  return { ok: true, email };
}
