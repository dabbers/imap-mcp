// Minimal OAuth 2.1 authorization server for trusted MCP clients and one user (you).
// - Dynamic Client Registration (stateless: client_id is a signed blob of its redirect_uris)
// - Authorization code + PKCE S256; the "login" is a TOTP code from your authenticator
// - Access tokens are HMAC-signed, expire after ACCESS_TOKEN_DAYS, and there are NO refresh
//   tokens, so clients must send you back to the TOTP page when a token expires.
// - TOKEN_EPOCH env: bump it to invalidate every token ever issued.

import crypto from "node:crypto";
import express, { type Request, type Response, type Router } from "express";
import { verifyTotp } from "./totp.js";

export interface OAuthConfig {
  issuer: string;            // https://mail-mcp.example.com
  resource: string;          // exact MCP URL incl. secret path
  signingKey: Buffer;
  totpSecret: string;
  accessTokenDays: number;
  readonly epoch: string;
  onAuthorized?: () => void;
  isRedirectAllowed: (uri: string) => boolean;
}

// ---------- signed blobs ----------
function b64u(b: Buffer) { return b.toString("base64url"); }
function sign(key: Buffer, payload: object, kind: string): string {
  const body = b64u(Buffer.from(JSON.stringify({ ...payload, k: kind })));
  const mac = b64u(crypto.createHmac("sha256", key).update(body).digest());
  return `${body}.${mac}`;
}
function verify<T extends object>(key: Buffer, blob: string, kind: string): T | null {
  const parts = blob.split(".");
  if (parts.length !== 2) return null;
  const [body, mac] = parts;
  if (!/^[A-Za-z0-9_-]+$/.test(body) || !/^[A-Za-z0-9_-]{43}$/.test(mac)) return null;
  const want = crypto.createHmac("sha256", key).update(body).digest();
  const got = Buffer.from(mac, "base64url");
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    return p.k === kind ? (p as T) : null;
  } catch { return null; }
}

type Client = { rid: string[]; k: string };
type Code = { c: string; r: string; ch: string; aud: string; scope: string; iss: string; exp: number; n: string; k: string };
type Token = { exp: number; e: string; n: string; k: string; aud: string; scope: string; iss: string };
const MAIL_SCOPE = "mail:read";

export function verifyAccessToken(cfg: OAuthConfig, header: string | undefined): boolean {
  const t = header?.startsWith("Bearer ") ? header.slice(7) : "";
  if (!t) return false;
  const p = verify<Token>(cfg.signingKey, t, "at");
  return !!p && p.e === cfg.epoch && p.exp > Date.now() / 1000
    && p.aud === cfg.resource && p.iss === cfg.issuer && p.scope === MAIL_SCOPE;
}

export function challenge(cfg: OAuthConfig, res: Response) {
  res.status(401)
    .set("WWW-Authenticate", `Bearer resource_metadata="${cfg.issuer}/.well-known/oauth-protected-resource${new URL(cfg.resource).pathname}", scope="${MAIL_SCOPE}"`)
    .json({ error: "unauthorized" });
}

// ---------- TOTP guess limiting ----------
// Per-IP: 5 failures/min, then exponential backoff for that IP only, so a flood from one
// address cannot lock the real user out. A small global ceiling still bounds total guess rate
// across many IPs (a 6-digit space needs ~500k guesses; 300/min global = ~28h expected, and
// the ±1-step window means a code is only valid ~90s, so distributed brute force is infeasible).
type IpState = { fails: number[]; lockedUntil: number };
const ipState = new Map<string, IpState>();
const globalFails: number[] = [];
function totpAttemptAllowed(ip: string): boolean {
  const now = Date.now();
  while (globalFails.length && globalFails[0] <= now - 60_000) globalFails.shift();
  if (globalFails.length >= 300) return false;
  const st = ipState.get(ip) ?? { fails: [], lockedUntil: 0 };
  if (st.lockedUntil > now) return false;
  st.fails = st.fails.filter((t) => t > now - 60_000);
  if (ipState.size > 10_000) ipState.clear(); // bound memory under a flood of spoofed/rotating IPs
  ipState.set(ip, st);
  return st.fails.length < 5;
}
function totpFailed(ip: string) {
  const now = Date.now();
  globalFails.push(now);
  const st = ipState.get(ip) ?? { fails: [], lockedUntil: 0 };
  st.fails.push(now);
  if (st.fails.length >= 5) st.lockedUntil = now + Math.min(3_600_000, 60_000 * 2 ** (st.fails.length - 5));
  ipState.set(ip, st);
}
// Replay cache: a code accepted once is dead for the rest of its window.
const usedTotp = new Map<string, number>();
const usedCodes = new Set<string>(); // single-use enforcement for auth codes (5-min lifetime)

const page = (title: string, body: string, head = "") => `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>${title}</title>${head}<style>body{font:16px system-ui;max-width:28rem;margin:4rem auto;padding:0 1rem;color:#222}input{font:inherit;font-size:1.5rem;letter-spacing:.3em;width:100%;padding:.5rem;box-sizing:border-box}button,.btn{font:inherit;padding:.6rem 1.2rem;margin-top:1rem}.btn{display:inline-block;border:1px solid #888;border-radius:4px;color:inherit;text-decoration:none;background:#f3f3f3}code{background:#eee;padding:.1em .3em}.err{color:#b00}</style>
<body>${body}</body>`;

export function oauthRouter(cfg: OAuthConfig): Router {
  const r = express.Router();
  const form_ = express.urlencoded({ extended: false, limit: "8kb" });
  const json = express.json({ limit: "8kb" });

  // --- discovery ---
  r.get("/.well-known/oauth-authorization-server", (_q, res) => res.json({
    issuer: cfg.issuer,
    authorization_response_iss_parameter_supported: true,
    authorization_endpoint: `${cfg.issuer}/oauth/authorize`,
    token_endpoint: `${cfg.issuer}/oauth/token`,
    registration_endpoint: `${cfg.issuer}/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [MAIL_SCOPE],
  }));
  const prm = (_q: Request, res: Response) => res.json({
    resource: cfg.resource,
    authorization_servers: [cfg.issuer],
    scopes_supported: [MAIL_SCOPE],
    bearer_methods_supported: ["header"],
  });
  // Only the secret-suffixed path serves the real resource URL. The bare path exists for
  // clients that probe it, but must not reveal the secret.
  r.get(`/.well-known/oauth-protected-resource${new URL(cfg.resource).pathname}`, prm);
  r.get("/.well-known/oauth-protected-resource", (_q, res) => res.status(404).end());

  // --- dynamic client registration (stateless) ---
  r.post("/oauth/register", json, (q, res) => {
    const uris: unknown = q.body?.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || !uris.every((u) => typeof u === "string" && cfg.isRedirectAllowed(u))) {
      return res.status(400).json({ error: "invalid_redirect_uri", error_description: "redirect_uri not allowed" });
    }
    if (q.body?.token_endpoint_auth_method !== undefined && q.body.token_endpoint_auth_method !== "none") {
      return res.status(400).json({ error: "invalid_client_metadata", error_description: "Only public clients with PKCE are supported" });
    }
    const client_id = sign(cfg.signingKey, { rid: uris }, "cl");
    res.status(201).json({
      client_id, redirect_uris: uris, token_endpoint_auth_method: "none",
      grant_types: ["authorization_code"], response_types: ["code"], client_name: String(q.body?.client_name ?? "client").slice(0, 100),
    });
  });

  // --- authorize: show TOTP form ---
  // A missing resource/scope is accepted for existing Claude clients, but any
  // supplied value must identify this MCP server and its only supported scope.
  const resourceValid = (value: unknown) => value === undefined || value === cfg.resource;
  const scopeValid = (value: unknown) => value === undefined || value === "" || value === MAIL_SCOPE;
  type Authz = { client_id: string; redirect_uri: string; code_challenge: string; state: string; resource: string; scope: string };
  type AuthzError = { err: string; error?: string; redirect_uri?: string; state?: string };
  function parseAuthz(src: Record<string, unknown>): Authz | AuthzError {
    const client_id = String(src.client_id ?? "");
    const redirect_uri = String(src.redirect_uri ?? "");
    const code_challenge = String(src.code_challenge ?? "");
    const state = String(src.state ?? "");
    const cl = verify<Client>(cfg.signingKey, client_id, "cl");
    if (!cl) return { err: "unknown client_id" };
    // Re-check the current policy too, so formerly allowed clients cannot keep
    // receiving authorization codes after their configured redirect is removed.
    if (!cl.rid.includes(redirect_uri) || !cfg.isRedirectAllowed(redirect_uri)) return { err: "redirect_uri not registered" };
    const fail = (error: string, err: string): AuthzError => ({ error, err, redirect_uri, state });
    if (String(src.response_type ?? "code") !== "code") return fail("unsupported_response_type", "unsupported response_type");
    if (String(src.code_challenge_method ?? "") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(code_challenge)) return fail("invalid_request", "PKCE S256 required");
    if (!resourceValid(src.resource)) return fail("invalid_target", "resource does not match this MCP server");
    if (!scopeValid(src.scope)) return fail("invalid_scope", "unsupported scope");
    return { client_id, redirect_uri, code_challenge, state, resource: cfg.resource, scope: MAIL_SCOPE };
  }

  r.use("/oauth/authorize", (_q, res, next) => {
    res.set({ "X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'; default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
      "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    next();
  });
  const esc = (v: string) => v.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  function form(a: Authz, err?: string) {
    const host = new URL(a.redirect_uri).host;
    const hidden = (["client_id", "redirect_uri", "code_challenge", "state", "resource", "scope"] as const)
      .map((k) => `<input type=hidden name=${k} value="${esc(a[k])}">`).join("");
    return page("Connect mail", `<h1>Connect read-only mail</h1>
<p>Granting <code>${esc(host)}</code> read access for <b>${cfg.accessTokenDays} days</b>. Enter the current code from your authenticator.</p>
${err ? `<p class=err>${err}</p>` : ""}<form method=post action="/oauth/authorize">${hidden}<input type=hidden name=code_challenge_method value=S256>
<input name=totp inputmode=numeric autocomplete=one-time-code pattern="[0-9]{6}" placeholder="000000" autofocus required>
<button>Approve</button></form>`);
  }

  function callback(uri: string, state: string | undefined, params: Record<string, string>) {
    const u = new URL(uri);
    for (const [key, value] of Object.entries(params)) u.searchParams.set(key, value);
    if (state) u.searchParams.set("state", state);
    u.searchParams.set("iss", cfg.issuer); // RFC 9207 issuer identification
    return u.toString();
  }

  // Avoid cross-origin redirect responses to a TOTP form POST (iOS CSP issue).
  function returnPage(res: Response, url: string, approved: boolean) {
    const href = esc(url);
    const title = approved ? "Approved" : "Unable to authorize";
    return res.send(page(title, `<h1>${title}</h1><p>Returning you to your MCP client…</p>
<p><a class=btn href="${href}">Continue to your MCP client</a></p>`, `<meta http-equiv=refresh content="0;url=${href}">`));
  }
  function authzError(res: Response, e: AuthzError, isPost: boolean) {
    // Never redirect an unknown client or an unregistered redirect URI.
    if (!e.redirect_uri || !e.error) return res.status(400).send(page("Error", `<h1>Invalid request</h1><p class=err>${e.err}</p>`));
    const url = callback(e.redirect_uri, e.state, { error: e.error, error_description: e.err });
    return isPost ? returnPage(res, url, false) : res.redirect(302, url);
  }

  r.get("/oauth/authorize", (q, res) => {
    const a = parseAuthz(q.query as Record<string, unknown>);
    if ("err" in a) return authzError(res, a, false);
    res.send(form(a));
  });

  r.post("/oauth/authorize", form_, (q, res) => {
    const a = parseAuthz(q.body ?? {});
    if ("err" in a) return authzError(res, a, true);
    const ip = q.ip ?? "";
    if (!totpAttemptAllowed(ip)) return res.status(429).send(page("Slow down", "<h1>Too many attempts</h1><p>Try again later.</p>"));
    const totp = String(q.body?.totp ?? "").replace(/\s/g, "");
    const now = Date.now();
    for (const [k, t] of usedTotp) if (t <= now - 120_000) usedTotp.delete(k);
    const reused = usedTotp.has(totp);
    if (!/^\d{6}$/.test(totp) || reused || !verifyTotp(cfg.totpSecret, totp)) {
      totpFailed(ip);
      console.log(JSON.stringify({ ts: new Date().toISOString(), oauth: "totp_fail", reused, ip }));
      // Re-render the form in place: the iOS sign-in sheet has no Back button.
      return res.status(401).send(form(a, reused
        ? "That code was already used. Wait for the next code from your authenticator."
        : "Wrong code. Try again."));
    }
    usedTotp.set(totp, now);
    const nonce = crypto.randomBytes(12).toString("base64url");
    const code = sign(cfg.signingKey, { c: a.client_id, r: a.redirect_uri, ch: a.code_challenge, aud: a.resource, scope: a.scope, iss: cfg.issuer, exp: Math.floor(Date.now() / 1000) + 300, n: nonce }, "ac");
    console.log(JSON.stringify({ ts: new Date().toISOString(), oauth: "totp_ok", ip: q.ip }));
    return returnPage(res, callback(a.redirect_uri, a.state, { code }), true);
  });

  // --- token ---
  r.post("/oauth/token", form_, (q, res) => {
    const b = q.body ?? {};
    if (b.grant_type === "refresh_token") return res.status(400).json({ error: "invalid_grant", error_description: "refresh not supported; re-authorize" });
    if (b.grant_type !== "authorization_code") return res.status(400).json({ error: "unsupported_grant_type" });
    if (!resourceValid(b.resource)) return res.status(400).json({ error: "invalid_target" });
    if (!scopeValid(b.scope)) return res.status(400).json({ error: "invalid_scope" });
    const c = verify<Code>(cfg.signingKey, String(b.code ?? ""), "ac");
    if (!c || c.exp <= Date.now() / 1000 || usedCodes.has(c.n) || c.aud !== cfg.resource || c.iss !== cfg.issuer || c.scope !== MAIL_SCOPE) return res.status(400).json({ error: "invalid_grant" });
    if (String(b.client_id ?? "") !== c.c || String(b.redirect_uri ?? "") !== c.r || !cfg.isRedirectAllowed(c.r)) return res.status(400).json({ error: "invalid_grant" });
    const ver = String(b.code_verifier ?? "");
    const want = crypto.createHash("sha256").update(ver).digest("base64url");
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(ver) || want !== c.ch) return res.status(400).json({ error: "invalid_grant", error_description: "PKCE verification failed" });
    usedCodes.add(c.n);
    const t = setTimeout(() => usedCodes.delete(c.n), 600_000); (t as any).unref?.();

    const expires_in = Math.floor(cfg.accessTokenDays * 86400);
    const access_token = sign(cfg.signingKey, { exp: Math.floor(Date.now() / 1000) + expires_in, e: cfg.epoch, aud: c.aud, iss: c.iss, scope: c.scope, n: crypto.randomBytes(8).toString("base64url") }, "at");
    console.log(JSON.stringify({ ts: new Date().toISOString(), oauth: "token_issued", ip: q.ip, expires_in }));
    cfg.onAuthorized?.();
    res.set("Cache-Control", "no-store").json({ access_token, token_type: "Bearer", expires_in, scope: MAIL_SCOPE });
  });

  return r;
}
