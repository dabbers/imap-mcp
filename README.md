# imap-mcp-ro

Read-only IMAP MCP server (Streamable HTTP, stateless) for Claude and ChatGPT custom connectors.

## Tools
- `list_folders` — allowed folders only (`ALLOWED_FOLDERS`: comma-separated paths, or `*` for all; default `*`)
- `search_messages` — envelope metadata, newest first, filtered by from/to/subject/date, clamped to `MAX_DAYS_BACK`. **No body text search** (it would be a code-guessing oracle).
- `get_message` — plain-text body (HTML flattened, links/images stripped, length-capped), attachment list only

HTML normalization happens before sensitivity scoring and the visible-text budget. Genuine plain-text MIME parts are preferred; recognizable documents or fragments incorrectly labeled as text/plain are flattened too. HTML parsing is bounded by the message-size limit, a DOM-depth limit and a conservative markup-count limit; excessively complex input is marked truncated. Styles, scripts, templates and image/link targets are not returned. Plain-text code snippets and prose containing angle brackets are left alone. The HTML classification is intentionally heuristic.

## Read-only guarantees
- Mailboxes opened with `EXAMINE` (`readOnly: true`); fetches use `BODY.PEEK`, so nothing is marked read.
- No write, move, delete, flag, append or SMTP code paths exist.
- Folder allowlist and date window enforced server-side.
- The IMAP credential itself should still be an IMAP-only identity on a copy mailbox (below) — the app is read-only by construction, not at the protocol level.

## Auth-mail filtering (`src/sensitivity.ts`)
Each message is scored locally on sender, subject, body, recipients and attachment filenames: OTP/2FA wording, a code near a keyword (digits, dashed, or 5–8-char alphanumerics like Steam's), standalone code lines, "code is …" phrasing, backup/recovery codes, temporary passwords, tokenized or auth-path links, short expiry, "don't share", password-reset language, blocklisted senders. Before scoring, text is NFKC-normalized, every script's decimal digits are mapped to ASCII, invisible/bidi characters are stripped, and spaced digits collapsed. Subject, from/to/cc and filenames in *every* response go through the same code/link masking as bodies.

- Score ≥ `SENSITIVE_THRESHOLD`: **omitted from search results entirely** and `get_message` returns metadata with `subject: "[withheld]"` and no body. Withheld mail is never downloaded.
- Below threshold: codes and auth links are still masked inline.
- All regexes are linear; bodies are capped at `MAX_BODY_CHARS` before scoring. `test/sens.mjs` includes a 1 MB ReDoS regression.

Run `npm run build && node test/sens.mjs` to check the rules.

## Access control (three layers)
1. **IP allowlist** — MCP and machine-called OAuth routes (`/oauth/token`, `/oauth/register`) accept only configured connector networks. Default: Anthropic's published `160.79.104.0/21`. For ChatGPT, add the current OpenAI connector prefixes as described below. The same `ALLOWED_CIDRS` value configures Express and Traefik; IPv4, IPv6, and mapped IPv4 socket addresses are supported. Requests outside the allowlist receive 403. The TOTP page remains browser-accessible. Do not disable the IP restriction on a public mail server; an allowlisted network is not a substitute for user authentication.
2. **OAuth with TOTP** — a built-in OAuth 2.1 server (DCR, PKCE S256, RFC 9207 issuer identification). The consent page requires a code from your authenticator. Tokens are HMAC-signed, expire after `ACCESS_TOKEN_DAYS` (default 14) and bind the issuer, exact MCP resource, `mail:read` scope, and revocation epoch. No refresh tokens are issued: reconnect with a fresh TOTP when a token expires. TOTP guessing: 5 failures/min per IP then exponential lockout for that IP, 300/min global ceiling, accepted codes cannot be replayed in their window. Auth codes are single-use within a process and live 5 minutes. Only exact known/registered redirect URIs are allowed (Claude, ChatGPT's stable callback, the existing Claude Code loopback exception, and explicitly pinned HTTPS callbacks in `OAUTH_EXTRA_REDIRECT_URIS`). Startup refuses invalid signing keys or TOTP secrets. The TOTP page sends `frame-ancestors 'none'`. `TOKEN_EPOCH`: change it to kill every token at once.
3. **Secret URL path** — still required on top; treat the URL as a password.

Set up: `node dist/gen-totp.js` prints `TOTP_SECRET`, `TOKEN_SIGNING_KEY` and an `otpauth://` URI to add to your authenticator. Connect in Claude with DCR (no static client secret), approve, enter the code.

After a correct TOTP the page returns 200 and navigates itself back to the verified client callback (meta refresh and manual continue link). The page's CSP has `form-action 'self'`; a cross-origin redirect from the form POST can silently fail on iOS. The 200 page preserves that workaround.

### Adding ChatGPT

Keep the default Claude network allowlist if you only use Claude. To enable both providers:

1. From a checkout of the repo on a machine with Node 22+ and internet access, run:

   ```sh
   node scripts/connector-cidrs.mjs
   ```

   This fetches OpenAI's published [ChatGPT connector prefixes](https://openai.com/chatgpt-connectors.json), validates them, and combines them with the default Claude CIDR. If needed, set `BASE_CONNECTOR_CIDRS` to your separately maintained non-OpenAI prefixes, or pass an already downloaded copy of the official JSON as the first argument. The script prints configuration only; it never modifies a firewall or opens access on errors.
2. Paste the generated `ALLOWED_CIDRS=...` into Dokploy's Environment tab, confirm TOTP/signing-key auth is configured, and redeploy. Express and Traefik use this single setting. Re-run the generator periodically and redeploy when upstream ranges change; review [OpenAI's network guidance](https://developers.openai.com/api/docs/guides/ip-addresses). Do not keep appending old OpenAI ranges to `BASE_CONNECTOR_CIDRS`.
3. In [ChatGPT Plugins](https://chatgpt.com/plugins), add a custom MCP server with the existing canonical URL `https://<PUBLIC_HOST>/mcp/<MCP_PATH_SECRET>`. Select OAuth, use discovery/Dynamic Client Registration (public client, no client secret), and select `mail:read` if a scope is requested. The stable callback is `https://chatgpt.com/connector_platform_oauth_redirect`. For a previously created plugin that displays a callback-ID-specific URL, add that **exact** HTTPS URI to `OAUTH_EXTRA_REDIRECT_URIS` and redeploy, or create a new connection. Do not use wildcard callback URLs.
4. Complete TOTP consent and verify the plugin discovers the three read-only tools. Request a folder listing or a narrow, non-sensitive message search to verify the live connection. See the [OpenAI OAuth guide](https://developers.openai.com/plugins/build/auth).

**Migration:** Existing access tokens from before audience/scope/issuer binding are intentionally rejected. Reconnect Claude once after deploying this update; no new TOTP secret or signing key is necessary. The existing client IDs and Claude callback remain accepted. The server still has a single user and global budgets/revocation epoch across all clients. Refresh remains deliberately unsupported.

### Validation

`npm ci && npm test` compiles TypeScript and runs IP/CIDR, sensitivity, MIME/HTML normalization, budget, epoch, and full OAuth integration tests for both Claude and ChatGPT callback flows, using local synthetic clients and no live mailbox. The tests verify discovery, public DCR, issuer identification, exact redirects, PKCE, TOTP, wrong resource/scope, signature and claim rejection, expiry, restart/epoch behavior, read-only tool listing and the iOS-safe completion page. Neither a live provider sign-in nor access through a deployed Traefik instance is exercised by these local tests.

## Exfiltration budgets
Sized for how an assistant uses mail, so a stolen token can't bulk-export. All sliding windows, global:

| Budget | Default |
|---|---|
| tool calls / minute | 30 |
| searches / hour | 40 |
| rows per search | ≤ 20 |
| message bodies / hour | 20 |
| message bodies / day | 80 |
| distinct messages / day | 60 (re-reads of the same uid don't count) |

Worst case with a valid token: **60 unique bodies in 24 h, then nothing until the window slides.** Withheld (sensitive) messages are never downloaded, so they cost nothing.

Over-budget calls return a tool error that tells the model not to retry. Rejections come in two kinds:

- **Pacing** (calls/minute, searches/hour, bodies/hour): the caller is going fast. The call is refused, nothing else happens. Claude fans out parallel calls (a morning brief can fire a dozen searches at once), so these happen in ordinary use and must not cost you a sign-in.
- **Ceiling** (bodies/day, distinct messages/day): the caller is pushing against the most mail a token can ever read. These count toward the tripwire.

**Tripwire:** `TRIPWIRE_REJECTS` (5) *ceiling* rejects within an hour revokes the current token on the spot (logged as `TRIPWIRE`); the connector shows as disconnected and you must enter a fresh TOTP. A fresh TOTP clears the trip and the *hourly* windows so your new session isn't punished for the abuser's usage; the daily and distinct-uid caps are not reset, so re-authorizing never raises the exfiltration ceiling. Pacing rejects never trip it, so a stolen token is still held to the same 60-unique-bodies-a-day ceiling; it just isn't revoked for being fast.

The revocation epoch is persisted to the `imap-mcp-state` volume (`EPOCH_FILE`, default `/data/epoch`), so a restart or redeploy neither un-revokes a tripped token nor kills the token you made with a fresh TOTP after the trip. (It used to live on tmpfs, which did both.) To check whether the tripwire is why you had to reconnect: `docker logs <container> 2>&1 | grep TRIPWIRE`.

A body-withheld read (sensitive verdict only after download) still counts against the body budgets — conservative on purpose.

Counters live in process memory and reset on container restart, which a token holder cannot trigger.

## Abuse limits
- `RATE_LIMIT_PER_MIN` (default 120) raw requests on the MCP endpoint; `MAX_CONCURRENT` (1) IMAP session, 8 queued.
- `MAX_MESSAGE_BYTES` (3 MB): larger mail is refused, not downloaded. IMAP connect/greeting timeouts 10 s.
- `mem_limit` 256 MB, `pids_limit` 64, log rotation, read-only root FS (only `/tmp` tmpfs and the `/data` state volume are writable), no capabilities, non-root.
- With `PUBLIC_HOST` set, requests with any other `Host` header are rejected (403).

## Logging
One JSON line per tool call: timestamp, client IP (`X-Forwarded-For` via Traefik), user-agent, tool, folder, uid, result count, duration, and for withheld reads the score and matched signals. **Search terms and message content are never logged.**

## Deploy on Dokploy
1. Push this folder to a git repo; in Dokploy create a **Compose** app from it.
2. Set env vars from `.env.example` in the Environment tab.
3. Domains tab: add `mail-mcp.yourdomain` → service `imap-mcp`, port 3000, HTTPS. Set `PUBLIC_HOST` to the same name.
4. In claude.ai: Settings → Connectors → Add custom connector → `https://mail-mcp.yourdomain/mcp/<MCP_PATH_SECRET>`.
5. Check whether Traefik access logging is on (`/etc/dokploy/traefik/traefik.yml`, `accessLog:`). If it is, the secret path is written to disk on every request; disable it or add a redacting filter.

## Credential setup (Migadu)
Create an identity with a **custom password** and only "May access over IMAP" enabled (no send, POP3, ManageSieve, receive). Prefer pointing it at a dedicated copy mailbox fed by a forward rule, with retention matching `MAX_DAYS_BACK`, so the server never holds a credential to your primary mailbox. Set an expiry on the identity and rotate `MCP_PATH_SECRET` (re-add the connector) on any suspicion of leakage.

## Known limits
- If a provider changes its egress ranges, the allowlist fails closed — update the shared `ALLOWED_CIDRS` setting and redeploy.
- If your domain is proxied through Cloudflare (orange cloud), the client IP Traefik sees is Cloudflare's and the allowlist will block everything. Keep it DNS-only, or configure Traefik to trust Cloudflare's `CF-Connecting-IP`.
- Heuristic filtering can miss unusually-worded OTP mail; the copy-mailbox + Sieve approach (don't copy known auth senders) is the stronger layer.
- Prompt injection via mail content is inherent to the use case: every result is labeled untrusted, but the model holding other write-capable connectors is the real risk surface.
