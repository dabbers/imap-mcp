import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { base32Encode, verifyTotp } from "../dist/totp.js";

const provider = process.argv[2] ?? "claude";
assert.ok(["claude", "chatgpt"].includes(provider), "choose claude or chatgpt");
const redirectUri = provider === "chatgpt"
  ? "https://chatgpt.com/connector_platform_oauth_redirect"
  : "https://claude.ai/api/mcp/auth_callback";
const extraRedirect = "https://chatgpt.com/connector/oauth/exact-test";
const SECRET = crypto.randomBytes(32).toString("hex");
const TOTP_KEY = crypto.randomBytes(20);
const TOTP = base32Encode(TOTP_KEY);
const SIGNING = crypto.randomBytes(32);
const PORT = 3998;
const HOST = `localhost:${PORT}`;
const issuer = `https://${HOST}`;
const B = `http://${HOST}`;
const fix = (url) => url.replace(issuer, B);
const resource = `${issuer}/mcp/${SECRET}`;
const mcp = fix(resource);
const STATE = fs.mkdtempSync(path.join(os.tmpdir(), "imap-mcp-test-"));
const EPOCH_FILE = path.join(STATE, "epoch");
const epoch = "1.1700000000000";
fs.writeFileSync(EPOCH_FILE, epoch);
const env = {
  ...process.env, EPOCH_FILE, TOKEN_EPOCH: "1", IMAP_USER: "x", IMAP_PASS: "x",
  MCP_PATH_SECRET: SECRET, PORT: String(PORT), PUBLIC_HOST: HOST, TOTP_SECRET: TOTP,
  TOKEN_SIGNING_KEY: SIGNING.toString("hex"), ACCESS_TOKEN_DAYS: "0.00016",
  ALLOWED_CIDRS: "127.0.0.1/32,::1/128,192.0.2.0/24",
  OAUTH_EXTRA_REDIRECT_URIS: extraRedirect,
};
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let srv;
async function start() {
  const p = spawn(process.execPath, ["dist/index.js"], { env, stdio: ["ignore", "pipe", "pipe"] });
  srv = p;
  p.stdout.on("data", (d) => process.stdout.write("  [srv] " + d));
  p.stderr.on("data", (d) => process.stdout.write("  [srv!] " + d));
  for (let i = 0; i < 100; i++) {
    if (p.exitCode !== null) throw new Error("server exited before readiness");
    try { if ((await fetch(B + "/healthz")).ok) return; } catch {}
    await delay(50);
  }
  throw new Error("server readiness timed out");
}
async function stop() {
  const p = srv;
  srv = undefined;
  if (!p || p.exitCode !== null || p.signalCode !== null) return;
  const done = once(p, "exit");
  p.kill();
  await done;
}

const H = { "content-type": "application/json", accept: "application/json, text/event-stream" };
const msg = (method, params) => JSON.stringify({jsonrpc: "2.0", id: 1, method, ...(params ? {params} : {})});
const check = (name, ok) => { assert.ok(ok, name); console.log("PASS " + provider + ": " + name); };
const rpc = (method, options = {}, params) => fetch(mcp, { method: "POST", headers: {...H, ...options}, body: msg(method, params) });
function totpNow() {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const digest = crypto.createHmac("sha1", TOTP_KEY).update(counter).digest();
  return String((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}
function signedToken(claims) {
  const body = Buffer.from(JSON.stringify({ ...claims, k: "at" })).toString("base64url");
  return body + "." + crypto.createHmac("sha256", SIGNING).update(body).digest("base64url");
}
const authHeaders = (token) => ({ authorization: `Bearer ${token}` });

try {
  await start();
  // Simulate a trusted reverse proxy's client address on localhost; no actual
  // provider networks or mailbox credentials are needed for this test.
  let r = await rpc("initialize", {"x-forwarded-for":"198.51.100.1"});
  check("unlisted IP blocked before auth", r.status === 403);
  r = await rpc("initialize", {"x-forwarded-for":"192.0.2.5"});
  check("allowed IP receives 401 discovery challenge", r.status === 401);
  r = await fetch(mcp);
  check("unauthenticated GET also advertises discovery", r.status === 401 && !!r.headers.get("www-authenticate"));
  const www = r.headers.get("www-authenticate") ?? "";
  const prmUrl = fix(/resource_metadata="([^"]+)"/.exec(www)[1]);
  const prm = await (await fetch(prmUrl)).json();
  check("PRM includes exact canonical MCP resource and mail scope", prm.resource === resource && prm.scopes_supported[0] === "mail:read");
  check("bare discovery does not reveal the secret path", (await fetch(B + "/.well-known/oauth-protected-resource")).status === 404);
  const as = await (await fetch(fix(prm.authorization_servers[0]) + "/.well-known/oauth-authorization-server")).json();
  check("AS advertises DCR, public clients, S256 and RFC 9207", as.issuer === issuer && as.authorization_response_iss_parameter_supported === true &&
    as.code_challenge_methods_supported.includes("S256") && as.token_endpoint_auth_methods_supported.includes("none") && !!as.registration_endpoint);

  const register = (redirect, extra = {}, headers = {}) => fetch(fix(as.registration_endpoint), {
    method: "POST", headers: {"content-type":"application/json", ...headers},
    body: JSON.stringify({client_name:provider, redirect_uris:[redirect], token_endpoint_auth_method:"none", ...extra}),
  });
  r = await register(redirectUri, {}, {"x-forwarded-for":"198.51.100.1"});
  check("unauthorized network cannot register", r.status === 403);
  r = await register(redirectUri);
  const client = await r.json();
  check("DCR accepts provider callback with public client credentials", r.status === 201 && !!client.client_id && client.token_endpoint_auth_method === "none");
  r = await register(extraRedirect);
  check("exact configurable legacy callback accepted", r.status === 201);
  for (const redirect of ["https://evil.example/cb","https://chatgpt.com.evil.example/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/other", "https://chatgpt.com/connector_platform_oauth_redirect?next=evil"]) {
    check("DCR rejects unapproved callback", (await register(redirect)).status === 400);
  }
  check("unsupported token auth method rejected", (await register(redirectUri, {token_endpoint_auth_method:"client_secret_post"})).status === 400);
  const verifier = crypto.randomBytes(48).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const q = { response_type:"code", client_id:client.client_id, redirect_uri:redirectUri,
    code_challenge:challenge, code_challenge_method:"S256", state:"xyz",
    ...(provider === "chatgpt" ? {resource, scope:"mail:read"} : {}) };
  const authorize = (overrides = {}) => fetch(`${fix(as.authorization_endpoint)}?${new URLSearchParams({...q, ...overrides})}`, {redirect:"manual"});
  r = await authorize({redirect_uri: extraRedirect});
  check("registered client cannot redirect to another allowed URI", r.status === 400 && !r.headers.get("location"));
  r = await authorize({resource:"https://unrelated.example/mcp"});
  let url = new URL(r.headers.get("location"));
  check("invalid target error callback includes issuer and state", r.status === 302 && url.searchParams.get("error") === "invalid_target" &&
    url.searchParams.get("iss") === issuer && url.searchParams.get("state") === "xyz");
  r = await authorize({scope:"mail:write"});
  check("foreign scope is rejected", new URL(r.headers.get("location")).searchParams.get("error") === "invalid_scope");
  r = await authorize({code_challenge_method:"plain"});
  check("non-S256 grant is rejected", new URL(r.headers.get("location")).searchParams.get("error") === "invalid_request");
  r = await authorize();
  let html = await r.text();
  check("TOTP form preserves resource and scope", r.status === 200 && html.includes("name=totp") && html.includes('name=resource') && html.includes('name=scope'));
  const post = (totp) => fetch(fix(as.authorization_endpoint), { method:"POST", redirect:"manual",
    headers:{"content-type":"application/x-www-form-urlencoded"}, body:new URLSearchParams({...q,resource,scope:"mail:read",totp}) });
  const good = totpNow();
  let bad = "000000";
  while (verifyTotp(TOTP,bad)) bad = String((Number(bad)+1)%1e6).padStart(6,"0");
  r = await post(bad); html = await r.text();
  check("wrong TOTP rejected; form retained", r.status === 401 && html.includes("Wrong code") && html.includes("name=totp"));
  r = await post(good); html = await r.text();
  const unesc = (v) => v?.replaceAll("&amp;", "&");
  const loc = unesc(/<meta http-equiv=refresh content="0;url=([^"]+)">/.exec(html)?.[1]);
  const link = unesc(/<a class=btn href="([^"]+)">Continue to your MCP client<\/a>/.exec(html)?.[1]);
  url = new URL(loc);
  const code = url.searchParams.get("code");
  check("valid TOTP returns 200 (iOS CSP-safe) with exact callback, code, issuer and state", r.status === 200 && !r.headers.get("location") &&
    loc.startsWith(redirectUri + "?") && !!code && url.searchParams.get("iss") === issuer && url.searchParams.get("state") === "xyz");
  check("matching manual continue link and meta refresh before body", link === loc && html.indexOf("http-equiv=refresh") < html.indexOf("<body>"));
  r = await post(good); html = await r.text();
  check("TOTP replay rejected", r.status === 401 && html.includes("already used"));

  const tok = (overrides = {}, headers = {}) => fetch(fix(as.token_endpoint), { method:"POST",
    headers:{"content-type":"application/x-www-form-urlencoded",...headers},
    body:new URLSearchParams({grant_type:"authorization_code",code,client_id:client.client_id,redirect_uri:redirectUri,
      code_verifier:verifier, ...(provider === "chatgpt" ? {resource} : {}), ...overrides}) });
  check("unauthorized network cannot exchange code", (await tok({}, {"x-forwarded-for":"198.51.100.1"})).status === 403);
  check("wrong PKCE verifier rejected", (await tok({code_verifier:"wrong-verifier-wrong-verifier-wrong-verifier-wrong"})).status === 400);
  check("wrong token resource rejected", (await tok({resource:"https://other.example/mcp"})).status === 400);
  check("wrong token scope rejected", (await tok({scope:"mail:write"})).status === 400);
  check("wrong token redirect rejected", (await tok({redirect_uri:extraRedirect})).status === 400);
  r = await tok();
  const t = await r.json(), issuedAt = Date.now();
  check("access token issued with read scope; no refresh token", r.status === 200 && !!t.access_token && t.scope === "mail:read" && !t.refresh_token);
  const claims = JSON.parse(Buffer.from(t.access_token.split(".")[0], "base64url"));
  check("token claims bind exact audience, issuer, scope and epoch", claims.aud === resource && claims.iss === issuer && claims.scope === "mail:read" && claims.e === epoch);
  check("auth code replay rejected", (await tok()).status === 400);
  r = await tok({grant_type:"refresh_token",refresh_token:"anything"});
  check("refresh still requires reauthorization", r.status === 400 && (await r.json()).error === "invalid_grant");

  r = await rpc("initialize", authHeaders(t.access_token), {protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:provider,version:"test"}});
  check("authenticated MCP initialize succeeds", r.status === 200 && (await r.text()).includes("imap-readonly"));
  r = await rpc("tools/list", authHeaders(t.access_token));
  check("authenticated tool listing succeeds", r.status === 200);
  const toolListBody = await r.text();
  const payload = toolListBody.split("\n").find((line) => line.startsWith("data: "));
  const tools = JSON.parse(payload ? payload.slice(6) : toolListBody).result.tools;
  check("only the 3 expected tools, all marked read-only", tools.length === 3 && tools.every((tool) =>
    ["list_folders","search_messages","get_message"].includes(tool.name) && tool.annotations?.readOnlyHint === true));
  r = await fetch(mcp, {headers:authHeaders(t.access_token)});
  check("authenticated stateless GET returns 405", r.status === 405);
  r = await rpc("tools/list", authHeaders(t.access_token.slice(0,-2)+"xx"));
  check("tampered token rejected", r.status === 401);
  for (const overrides of [{aud:"https://other.example"}, {iss:"https://other.example"}, {scope:"mail:write"}, {aud:undefined}, {e:"old"}]) {
    r = await rpc("tools/list", authHeaders(signedToken({...claims, ...overrides})));
    check("valid signature but invalid claims rejected", r.status === 401);
  }

  await stop(); await start();
  check("token survives restart with persisted epoch", (await rpc("tools/list", authHeaders(t.access_token))).status === 200);
  fs.rmSync(EPOCH_FILE);
  await stop(); await start();
  check("lost epoch file invalidates the token", (await rpc("tools/list", authHeaders(t.access_token))).status === 401);
  fs.writeFileSync(EPOCH_FILE, epoch);
  await stop(); await start();
  await delay(Math.max(0, t.expires_in * 1000 + 1000 - (Date.now() - issuedAt)));
  check("expired token rejected", (await rpc("tools/list", authHeaders(t.access_token))).status === 401);
} finally {
  await stop();
  fs.rmSync(STATE,{recursive:true,force:true});
}
