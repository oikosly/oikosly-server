// Oikosly hub server. One file runs two ways:
//
//   Test server  (api.oikosly.com, Worker "oikosly-api", D1 "oikosly"):
//     anyone can try Oikosly with a test server code from Oikosly. A hub lasts 30 (or 90) days from the
//     code, and another code adds more days. When it runs out, the family can't get in, but nothing is
//     deleted until Oikosly chooses to. Oikosly's admin page is /admin.
//
//   Your own server (a family's own free Cloudflare account, made by the Oikosly setup kit):
//     one hub, never expires. Creating the hub (or moving one in) needs the SETUP_KEY the kit printed.
//
// The mode is "hosted" on api.oikosly.com (or when SERVER_MODE = "hosted"), otherwise "private".
//
// Setup (v1):
//   GET  /v1/health
//   GET  /v1/config                     mode, what setup needs, sign-in methods
//   POST /v1/households                 {household_name, your_name, tz, server_code | setup_key}
//   GET  /v1/me
//   PATCH /v1/household                 parent: {name?, tz?, allowed_methods?}
//   POST /v1/household/renew            parent (test server): {code} -> adds the code's days
//   GET  /v1/export                     organizer: the whole hub, for moving it somewhere else
//   POST /v1/import                     (own server) {setup_key, data} -> moves a hub in
//   POST /v1/household/moved            organizer: {to} after the new home has the hub; clears it here
//   GET  /v1/has-household/:id          does this server hold that hub? (checked before clearing the old copy)
//   GET  /v1/members, PATCH/DELETE /v1/members/:id
//   POST/GET /v1/codes, DELETE /v1/codes/:code   (family join codes; link_self signs in another of your devices)
//   POST /v1/join, GET /v1/join/status, GET /v1/requests, POST /v1/requests/:id, POST /v1/signout
//   POST /v1/recovery                   parent: make a new recovery code for yourself (replaces the old one)
//   GET  /v1/signout/check              before signing out: is this the last parent signed in anywhere?
//   GET  /v1/access/start, /v1/access/callback, POST /v1/access/exchange   Cloudflare Access sign-in (own servers)
//   POST /v1/access/ticket, GET/DELETE /v1/access                            parent: add, check or remove it
//   POST /v1/apple/nonce, POST /v1/auth/apple {identity_token, nonce}   Sign in with Apple (from the apps)
//   GET/POST/DELETE /v1/apple            signed in: check, link (with a fresh Apple token) or remove Sign in with Apple
//   POST /v1/google/nonce, POST /v1/auth/google {id_token, nonce}   Sign in with Google (from the iPad and iPhone apps)
//   GET/POST/DELETE /v1/google           signed in: check, link (with a fresh Google ID token) or remove Sign in with Google
//   POST /v1/passkey/nonce, POST /v1/auth/passkey   sign in with a passkey (from the apps)
//   POST /v1/passkey/options, GET/POST /v1/passkeys, DELETE /v1/passkeys/:id   signed in: add, list, remove passkeys
//   POST /v1/registry                    api.oikosly.com only: a hub adds its Hub ID, name and date made
//   GET/POST /v1/calendars, PATCH/DELETE /v1/calendars/:id, POST /v1/calendars/:id/refresh
//                                       calendar links (iCal/webcal): parents add, rename, set whose, remove or refresh.
//                                       Their events come back in GET /api/events as read-only rows (ids start fe-),
//                                       fetched again about hourly while the hub is in use. Only parents see the link.
//
// Recovery codes: 16 letters and numbers (shown as XXXX-XXXX-XXXX-XXXX). The organizer gets one when the hub
// is made, and any parent can make a new one. Typed where a join code goes, it signs that parent back in on
// any device, so a family is never locked out when every parent has signed out. Only a SHA-256 is stored.
//
// Hub data the apps read: /api/me, /api/logout, /api/events, /api/tasks, /api/meals, /api/photos, /api/wplan.
// Other /api/* answer {"soon":true} until they are moved over.
//
// Admin (test server only): /admin page, signed in with a one-time link emailed to ADMIN_EMAIL.
// An hourly cron emails ADMIN_EMAIL when a test hub runs out. Email uses the SEND binding (send_email),
// which on the free plan can only send to a verified address, which is all this needs.
//
// v3 sign-in (Dec 11, 2026): account first, parent invites, kid numbers, TV codes, devices. See "v3 sign-in" below.
//
// Sessions: the app sends "Authorization: Bearer <token>" (or Cookie: hub_session=<token>).
// Only a SHA-256 of each token is stored.

import { EmailMessage } from "cloudflare:email";

const COLORS = ["c8643c", "6b7a3a", "d9a441", "4f7cac", "a8577e", "3f8f7f", "8a6bbf", "c94f4f"];
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAX_NAME = 40;
const DAY_MS = 86400e3;
const HOSTED_HOSTS = ["api.oikosly.com"];
const DEFAULT_ADMIN_EMAIL = "";
const DEFAULT_MAIL_FROM = "alerts@oikosly.com";
const EXPORT_FORMAT = "oikosly-hub";
// "own" for a family's own server; "icloud" when this file runs inside the apps on the family's iCloud (env.STORAGE).
let OWN_KIND = "own";
const inICloud = (env) => env.STORAGE === "icloud";

const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "access-control-allow-origin": "*", ...extraHeaders },
  });
const err = (status, error, extra = {}) => json({ error, ...extra }, status);
const html = (s, status = 200, extraHeaders = {}) =>
  new Response(s, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "content-security-policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:",
      ...extraHeaders,
    },
  });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha = async (s) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const newToken = () => {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const id = (p) => p + "_" + crypto.randomUUID().replace(/-/g, "").slice(0, 20);
const randomCode = (n) => {
  const b = crypto.getRandomValues(new Uint8Array(n));
  return [...b].map((x) => CODE_ALPHABET[x % CODE_ALPHABET.length]).join("");
};
const newCode = () => randomCode(6);
const cleanName = (s) => String(s || "").replace(/\s+/g, " ").trim().slice(0, MAX_NAME);
const cleanCode = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const today = () => new Date().toISOString().slice(0, 10);
const sqlTime = (ms) => new Date(ms).toISOString().replace("T", " ").slice(0, 19);
const parseSql = (s) => (s ? Date.parse(String(s).replace(" ", "T") + "Z") : NaN);
const isoOut = (s) => (s ? String(s).replace(" ", "T") + "Z" : null);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const fmtCode = (c) => (c.length === 8 ? c.slice(0, 4) + "-" + c.slice(4) : c);

function isHosted(env, url) {
  if (env.SERVER_MODE === "hosted") return true;
  if (env.SERVER_MODE === "private") return false;
  return HOSTED_HOSTS.includes(url.hostname);
}

async function sameSecret(a, b) {
  if (!a || !b) return false;
  if ((await sha(String(a))) === (await sha(String(b)))) return true;
  // Setup keys are typed on TVs and phones: also accept them without dashes, spaces or capitals.
  const loose = (s) => String(s).toUpperCase().replace(/[^A-Z0-9]/g, "");
  return loose(a).length >= 12 && (await sha(loose(a))) === (await sha(loose(b)));
}

async function body(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

function tokenFrom(request) {
  const auth = request.headers.get("authorization") || "";
  if (auth.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim();
  const c = request.headers.get("cookie") || "";
  const m = c.match(/(?:^|;\s*)hub_session=([^;]+)/);
  if (m) return decodeURIComponent(m[1]);
  return "";
}

function cookieFrom(request, name) {
  const c = request.headers.get("cookie") || "";
  const m = c.match(new RegExp("(?:^|;\\s*)" + name + "=([^;]+)"));
  return m ? decodeURIComponent(m[1]) : "";
}

function deviceFrom(request) {
  return String(request.headers.get("user-agent") || "").slice(0, 60);
}

// Simple fixed-window limit kept in D1 (free tier friendly). Returns true when over the limit.
async function limited(env, key, max, windowSecs) {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare("SELECT n, window_start FROM rate WHERE key = ?1").bind(key).first();
  if (!row || now - row.window_start >= windowSecs) {
    await env.DB.prepare("INSERT OR REPLACE INTO rate(key, n, window_start) VALUES (?1, 1, ?2)").bind(key, now).run();
    return false;
  }
  if (row.n >= max) return true;
  await env.DB.prepare("UPDATE rate SET n = n + 1 WHERE key = ?1").bind(key).run();
  return false;
}

// ---------- recovery codes ----------

let recoveryReady = false;
async function ensureRecovery(env) {
  if (recoveryReady) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS recovery_codes (member_id TEXT PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE, code_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();
  recoveryReady = true;
}

const fmtRecovery = (c) => c.match(/.{1,4}/g).join("-");

// Makes a new recovery code for a member, replacing any old one. Returns the code, shown once.
async function newRecoveryCode(env, memberId) {
  await ensureRecovery(env);
  const code = randomCode(16);
  await env.DB.prepare("INSERT OR REPLACE INTO recovery_codes(member_id, code_hash) VALUES (?1, ?2)").bind(memberId, await sha("rc:" + code)).run();
  return fmtRecovery(code);
}

async function hasRecovery(env, memberId) {
  await ensureRecovery(env);
  return !!(await env.DB.prepare("SELECT 1 FROM recovery_codes WHERE member_id = ?1").bind(memberId).first());
}

async function makeRecovery(env, me) {
  if (me.member.role !== "parent") return err(403, "parents_only", { message: "Only parents have recovery codes." });
  if (await limited(env, "recovery:" + me.member.id, 10, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  return json({ ok: true, recovery_code: await newRecoveryCode(env, me.member.id) });
}

// Signs a parent back in with their recovery code. Called from /v1/join when the code is 16 characters.
async function recover(env, request, code, hosted) {
  await ensureRecovery(env);
  const row = await env.DB.prepare(
    "SELECT m.* FROM recovery_codes r JOIN members m ON m.id = r.member_id WHERE r.code_hash = ?1 AND m.status = 'active' AND m.role = 'parent'"
  )
    .bind(await sha("rc:" + code))
    .first();
  if (!row) return err(404, "code_not_found", { message: "That recovery code didn't work. Check it and try again." });
  const hh = await loadHousehold(env, row.household_id, hosted);
  if (!hh) return err(404, "code_not_found", { message: "That recovery code didn't work. Check it and try again." });
  // Signing back in still works after a test hub runs out, so its organizer can add a code to keep it going.
  const token = await startSession(env, row.id, request);
  return json({ ok: true, token, pending: false, linked: true, recovered: true, member: memberOut(row), household: hh });
}

// Before signing out: is anyone else who can let people in still signed in? Counts every parent's devices.
async function signoutCheck(env, me) {
  if (me.member.role !== "parent" || me.member.status !== "active") return json({ last_parent: false, has_recovery: false });
  const r = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM sessions s JOIN members m ON m.id = s.member_id WHERE m.household_id = ?1 AND m.role = 'parent' AND m.status = 'active' AND s.token_hash != ?2"
  )
    .bind(me.household.id, me.tokenHash)
    .first();
  return json({ last_parent: (r?.n || 0) === 0, has_recovery: await hasRecovery(env, me.member.id) });
}

// ---------- Cloudflare Access sign-in (a family's own server) ----------
// A family that runs its own hub can let Cloudflare Access (free for up to 50 people) sign parents in:
// with a code Cloudflare emails them, or with a passkey (Face ID, Touch ID). The kit's access.mjs makes an
// "Access for SaaS" OIDC app in the family's own Cloudflare account and sets ACCESS_TEAM (the team domain,
// like smiths.cloudflareaccess.com), ACCESS_CLIENT_ID and ACCESS_CLIENT_SECRET on this Worker.
// The app opens /v1/access/start in a secure browser sheet, and the sheet ends at oikosly://access?code=...
// (or ?linked=1, or ?error=...). Tickets, states and codes each work once, for 5 minutes, and only a
// SHA-256 of each is stored.

const ACCESS_RETURN = "oikosly://access";
const ACCESS_TTL = 300;

function accessConf(env) {
  const team = String(env.ACCESS_TEAM || "").trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "").toLowerCase();
  if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(team) || !env.ACCESS_CLIENT_ID || !env.ACCESS_CLIENT_SECRET) return null;
  const clientId = String(env.ACCESS_CLIENT_ID).trim();
  const base = `https://${team}/cdn-cgi/access/sso/oidc/${encodeURIComponent(clientId)}`;
  return { team, clientId, secret: String(env.ACCESS_CLIENT_SECRET).trim(), base };
}

let accessReady = false;
async function ensureAccess(env) {
  if (accessReady) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS access_flows (key_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, member_id TEXT, nonce TEXT, created_at INTEGER NOT NULL)"
  ).run();
  accessReady = true;
}

async function flowPut(env, kind, key, memberId = null, nonce = null) {
  await ensureAccess(env);
  const now = Math.floor(Date.now() / 1000);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM access_flows WHERE created_at < ?1").bind(now - FLOW_MAX_TTL),
    env.DB.prepare("INSERT INTO access_flows(key_hash, kind, member_id, nonce, created_at) VALUES (?1, ?2, ?3, ?4, ?5)").bind(
      await sha(kind + ":" + key),
      kind,
      memberId,
      nonce,
      now
    ),
  ]);
}

// Uses up a ticket, state or code. Returns its row, or null when it's unknown, used, or older than 5 minutes.
async function flowTake(env, kind, key, ttl = ACCESS_TTL) {
  if (!key) return null;
  await ensureAccess(env);
  const row = await env.DB.prepare("DELETE FROM access_flows WHERE key_hash = ?1 AND kind = ?2 RETURNING member_id, nonce, created_at")
    .bind(await sha(kind + ":" + key), kind)
    .first();
  if (!row || row.created_at < Math.floor(Date.now() / 1000) - ttl) return null;
  return row;
}

const toApp = (params) =>
  new Response(null, {
    status: 302,
    headers: { location: ACCESS_RETURN + "?" + new URLSearchParams(params), "cache-control": "no-store", "referrer-policy": "no-referrer" },
  });

const b64urlBytes = (s) =>
  Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(s).length + 3) % 4)), (ch) => ch.charCodeAt(0));

let accessKeys = { at: 0, url: "", keys: [] };
// Checks the ID token Access returned: its signature (Access's published keys), who it's for, and that it's fresh.
async function verifyIdToken(c, jwt, nonce) {
  try {
    const [h, p, s] = String(jwt || "").split(".");
    const head = JSON.parse(new TextDecoder().decode(b64urlBytes(h)));
    const claims = JSON.parse(new TextDecoder().decode(b64urlBytes(p)));
    if (head.alg !== "RS256") return null;
    const url = c.base + "/jwks";
    if (accessKeys.url !== url || Date.now() - accessKeys.at > 3600e3 || !accessKeys.keys.some((k) => k.kid === head.kid)) {
      const r = await fetch(url, { headers: { accept: "application/json" } });
      accessKeys = { at: Date.now(), url, keys: (await r.json()).keys || [] };
    }
    const jwk = accessKeys.keys.find((k) => k.kid === head.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlBytes(s), new TextEncoder().encode(h + "." + p)))) return null;
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(c.clientId)) return null;
    if (claims.iss && !String(claims.iss).startsWith("https://" + c.team)) return null;
    if (!(Number(claims.exp) > Date.now() / 1000 - 60)) return null;
    if (claims.nonce !== undefined && claims.nonce !== nonce) return null;
    return claims;
  } catch {
    return null;
  }
}

// GET /v1/access/start?mode=signin, or ?mode=link&ticket=T for a signed-in parent adding Access sign-in.
async function accessStart(env, request, url) {
  const c = accessConf(env);
  if (!c) return toApp({ error: "not_set_up" });
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "access:" + ip, 30, 3600)) return toApp({ error: "too_many" });
  let memberId = null;
  if (url.searchParams.get("mode") === "link") {
    const t = await flowTake(env, "ticket", url.searchParams.get("ticket") || "");
    if (!t) return toApp({ error: "expired" });
    memberId = t.member_id;
  }
  const state = newToken();
  const nonce = newToken();
  await flowPut(env, "state", state, memberId, nonce);
  const q = new URLSearchParams({ client_id: c.clientId, response_type: "code", scope: "openid email profile", redirect_uri: url.origin + "/v1/access/callback", state, nonce });
  return new Response(null, { status: 302, headers: { location: c.base + "/authorization?" + q, "cache-control": "no-store", "referrer-policy": "no-referrer" } });
}

// GET /v1/access/callback: Access sends the person back here after they sign in.
async function accessCallback(env, url) {
  const c = accessConf(env);
  if (!c) return toApp({ error: "not_set_up" });
  const st = await flowTake(env, "state", url.searchParams.get("state") || "");
  if (!st) return toApp({ error: "expired" });
  const code = url.searchParams.get("code") || "";
  if (!code || url.searchParams.get("error")) return toApp({ error: "cancelled" });
  let tok = null;
  try {
    const r = await fetch(c.base + "/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: url.origin + "/v1/access/callback", client_id: c.clientId, client_secret: c.secret }),
    });
    if (r.ok) tok = await r.json();
  } catch {}
  const claims = tok ? await verifyIdToken(c, tok.id_token, st.nonce) : null;
  const email = claims && claims.email ? String(claims.email).trim().toLowerCase() : "";
  if (!email) return toApp({ error: "access_failed" });

  if (st.member_id) {
    // Adding Access sign-in for a parent who started this from the app.
    const m = await env.DB.prepare("SELECT id, household_id FROM members WHERE id = ?1 AND status = 'active'").bind(st.member_id).first();
    if (!m) return toApp({ error: "expired" });
    if (!(await linkAccount(env, m.id, m.household_id, { provider: "cloudflare_access", subject: email, email }))) return toApp({ error: "email_in_use" });
    return toApp({ linked: "1" });
  }

  // Signing in: the app swaps this one-time code for a session (or a hub picker, or an account ticket).
  const pickup = newToken();
  await flowPut(env, "pickup", pickup, null, JSON.stringify({ provider: "cloudflare_access", subject: email, email }));
  return toApp({ code: pickup });
}

// POST /v1/access/exchange {code}: the app swaps the one-time code for a session on this device.
async function accessExchange(env, request, hosted) {
  const b = await body(request);
  const f = await flowTake(env, "pickup", String(b.code || ""));
  let a = null;
  try {
    a = f && f.nonce ? JSON.parse(f.nonce) : null;
  } catch {}
  if (!a || a.provider !== "cloudflare_access" || !a.subject) return err(404, "code_not_found", { message: "That sign-in took too long. Try again." });
  return accountSignIn(env, request, hosted, "cloudflare_access", a.subject, a.email, b);
}

// POST /v1/access/ticket: a parent gets a one-time ticket to add Access sign-in for themselves.
async function accessTicket(env, me) {
  if (!accessConf(env)) return err(404, "not_set_up", { message: "Cloudflare Access isn't set up on this hub's server yet." });
  const no = mayLink(me);
  if (no) return no;
  const ticket = newToken();
  await flowPut(env, "ticket", ticket, me.member.id);
  return json({ ok: true, ticket });
}

async function accessStatus(env, me) {
  const r = await env.DB.prepare("SELECT email FROM identities WHERE provider = 'cloudflare_access' AND member_id = ?1").bind(me.member.id).first();
  return json({ available: !!accessConf(env), email: r ? r.email : null });
}

async function accessUnlink(env, me) {
  const no = await keepsAdmin(env, me, "cloudflare_access");
  if (no) return no;
  await env.DB.prepare("DELETE FROM identities WHERE provider = 'cloudflare_access' AND member_id = ?1").bind(me.member.id).run();
  return json({ ok: true });
}

// ---------- Sign in with Apple (in the apps) ----------
// The apps show Apple's own "Sign in with Apple" button. Apple gives the app an identity token (a JWT it
// signs), and the app sends it here. Nothing needs setting up on any server: the token is checked against
// Apple's published keys, and it must be made for one of Oikosly's apps. A person first links their Apple
// Account in Settings while signed in; after that, Sign in with Apple signs them in on any new device.
// It only works while the family allows it ("apple" in the hub's allowed_methods, on for new hubs).
// Each try starts with a one-time nonce from POST /v1/apple/nonce, so a token can't be used twice.
const APPLE_ISS = "https://appleid.apple.com";
const APPLE_APPS = ["com.oikosly.app", "com.oikosly.app.phone"];
let appleKeys = { at: 0, keys: [] };
const APPLE_OFF = "Your family hasn't switched on Sign in with Apple. A parent can turn it on in More, then Family and sign-in.";

function appleAudiences(env) {
  const extra = String(env.APPLE_APP_IDS || "").split(",").map((s) => s.trim()).filter(Boolean);
  return [...APPLE_APPS, ...extra];
}

async function verifyAppleToken(env, jwt, nonce) {
  try {
    const [h, p, s] = String(jwt || "").split(".");
    if (!h || !p || !s) return null;
    const head = JSON.parse(new TextDecoder().decode(b64urlBytes(h)));
    const claims = JSON.parse(new TextDecoder().decode(b64urlBytes(p)));
    if (head.alg !== "RS256") return null;
    if (Date.now() - appleKeys.at > 3600e3 || !appleKeys.keys.some((k) => k.kid === head.kid)) {
      const r = await fetch(APPLE_ISS + "/auth/keys", { headers: { accept: "application/json" } });
      appleKeys = { at: Date.now(), keys: (await r.json()).keys || [] };
    }
    const jwk = appleKeys.keys.find((k) => k.kid === head.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlBytes(s), new TextEncoder().encode(h + "." + p)))) return null;
    if (claims.iss !== APPLE_ISS) return null;
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.some((a) => appleAudiences(env).includes(a))) return null;
    if (!(Number(claims.exp) > Date.now() / 1000 - 60)) return null;
    if (!nonce || claims.nonce !== nonce) return null;
    if (!claims.sub) return null;
    return claims;
  } catch {
    return null;
  }
}

// Checks the token and uses up its nonce. Returns Apple's claims, or null.
async function appleClaims(env, b) {
  const nonce = String(b.nonce || "");
  const claims = await verifyAppleToken(env, b.identity_token, nonce);
  if (!claims) return null;
  if (!(await flowTake(env, "apple_nonce", nonce))) return null;
  return claims;
}

// POST /v1/apple/nonce: a one-time nonce for the next Sign in with Apple.
async function appleNonce(env, request) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "apple:" + ip, 60, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  const nonce = newToken();
  await flowPut(env, "apple_nonce", nonce);
  return json({ ok: true, nonce });
}

// POST /v1/auth/apple {identity_token, nonce}: signs in whoever linked this Apple Account.
async function appleSignIn(env, request, hosted) {
  const b = await body(request);
  const claims = await appleClaims(env, b);
  if (!claims) return err(401, "apple_failed", { message: "Sign in with Apple didn't work. Try again." });
  return accountSignIn(env, request, hosted, "apple", String(claims.sub), claims.email ? String(claims.email).slice(0, 200) : null, b);
}

// POST /v1/apple {identity_token, nonce}: links the signed-in person's Apple Account.
async function appleLink(env, me, request) {
  if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });
  if (!me.household.allowed_methods.includes("apple")) return err(403, "apple_off", { message: APPLE_OFF });
  const no = mayLink(me);
  if (no) return no;
  const b = await body(request);
  const claims = await appleClaims(env, b);
  if (!claims) return err(401, "apple_failed", { message: "Sign in with Apple didn't work. Try again." });
  const email = claims.email ? String(claims.email).slice(0, 200) : null;
  if (!(await linkAccount(env, me.member.id, me.household.id, { provider: "apple", subject: String(claims.sub), email }))) {
    return err(409, "apple_in_use", { message: "That Apple Account is already linked to someone else here." });
  }
  return json({ ok: true, linked: true, email });
}

async function appleStatus(env, me) {
  const r = await env.DB.prepare("SELECT email FROM identities WHERE provider = 'apple' AND member_id = ?1").bind(me.member.id).first();
  return json({ available: true, linked: !!r, email: r ? r.email : null });
}

async function appleUnlink(env, me) {
  const no = await keepsAdmin(env, me, "apple");
  if (no) return no;
  await env.DB.prepare("DELETE FROM identities WHERE provider = 'apple' AND member_id = ?1").bind(me.member.id).run();
  return json({ ok: true });
}

// ---------- Sign in with Google (in the iPad and iPhone apps) ----------
// The apps open Google's own sign-in page (no Google code inside the app) with a one-time nonce from
// POST /v1/google/nonce, and Google hands back an ID token (a JWT it signs). The app sends it here. The token is
// checked against Google's published keys, and it must be made for one of Oikosly's Google clients (the iPad and
// iPhone apps). Like Apple, a person first links their Google account in Settings while signed in; after that,
// Sign in with Google signs them in on a new device. It only works while the family allows it ("google" in the
// hub's allowed_methods). While Oikosly's Google sign-in is in Google's testing mode, only accounts Oikosly has
// added as testers can use it.
const GOOGLE_ISS = ["https://accounts.google.com", "accounts.google.com"];
const GOOGLE_APPS = [
  "995350945396-r4f89kdemv6douvu78es37qd9ubicc7u.apps.googleusercontent.com", // iPad (com.oikosly.app)
  "995350945396-thh7rg4i22dkru158cfkjdstdggg0578.apps.googleusercontent.com", // iPhone (com.oikosly.app.phone)
];
let googleKeys = { at: 0, keys: [] };
const GOOGLE_OFF = "Your family hasn't switched on Sign in with Google. A parent can turn it on in More, then Family and sign-in.";
const GOOGLE_FAILED = "Sign in with Google didn't work. Try again.";

function googleAudiences(env) {
  const extra = String(env.GOOGLE_APP_CLIENT_IDS || "").split(",").map((s) => s.trim()).filter(Boolean);
  return [...GOOGLE_APPS, ...extra];
}

async function verifyGoogleToken(env, jwt, nonce) {
  try {
    const [h, p, s] = String(jwt || "").split(".");
    if (!h || !p || !s) return null;
    const head = JSON.parse(new TextDecoder().decode(b64urlBytes(h)));
    const claims = JSON.parse(new TextDecoder().decode(b64urlBytes(p)));
    if (head.alg !== "RS256") return null;
    if (Date.now() - googleKeys.at > 3600e3 || !googleKeys.keys.some((k) => k.kid === head.kid)) {
      const r = await fetch("https://www.googleapis.com/oauth2/v3/certs", { headers: { accept: "application/json" } });
      googleKeys = { at: Date.now(), keys: (await r.json()).keys || [] };
    }
    const jwk = googleKeys.keys.find((k) => k.kid === head.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlBytes(s), new TextEncoder().encode(h + "." + p)))) return null;
    if (!GOOGLE_ISS.includes(claims.iss)) return null;
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.some((a) => googleAudiences(env).includes(a))) return null;
    if (!(Number(claims.exp) > Date.now() / 1000 - 60)) return null;
    if (!nonce || claims.nonce !== nonce) return null;
    if (!claims.sub) return null;
    return claims;
  } catch {
    return null;
  }
}

async function googleClaims(env, b) {
  const nonce = String(b.nonce || "");
  const claims = await verifyGoogleToken(env, b.id_token, nonce);
  if (!claims) return null;
  if (!(await flowTake(env, "google_nonce", nonce))) return null;
  return claims;
}

// POST /v1/google/nonce: a one-time nonce for the next Sign in with Google.
async function googleNonce(env, request) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "google:" + ip, 60, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  const nonce = newToken();
  await flowPut(env, "google_nonce", nonce);
  return json({ ok: true, nonce });
}

// POST /v1/auth/google {id_token, nonce}: signs in whoever linked this Google account.
async function googleSignIn(env, request, hosted) {
  const b = await body(request);
  const claims = await googleClaims(env, b);
  if (!claims) return err(401, "google_failed", { message: GOOGLE_FAILED });
  const email = claims.email && claims.email_verified !== false ? String(claims.email).slice(0, 200) : null;
  return accountSignIn(env, request, hosted, "google", String(claims.sub), email, b);
}

// POST /v1/google {id_token, nonce}: links the signed-in person's Google account.
async function googleLink(env, me, request) {
  if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });
  if (!me.household.allowed_methods.includes("google")) return err(403, "google_off", { message: GOOGLE_OFF });
  const no = mayLink(me);
  if (no) return no;
  const b = await body(request);
  const claims = await googleClaims(env, b);
  if (!claims) return err(401, "google_failed", { message: GOOGLE_FAILED });
  const email = claims.email && claims.email_verified !== false ? String(claims.email).slice(0, 200) : null;
  if (!(await linkAccount(env, me.member.id, me.household.id, { provider: "google", subject: String(claims.sub), email }))) {
    return err(409, "google_in_use", { message: "That Google account is already linked to someone else here." });
  }
  return json({ ok: true, linked: true, email });
}

async function googleStatus(env, me) {
  const r = await env.DB.prepare("SELECT email FROM identities WHERE provider = 'google' AND member_id = ?1").bind(me.member.id).first();
  return json({ available: true, linked: !!r, email: r ? r.email : null });
}

async function googleUnlink(env, me) {
  const no = await keepsAdmin(env, me, "google");
  if (no) return no;
  await env.DB.prepare("DELETE FROM identities WHERE provider = 'google' AND member_id = ?1").bind(me.member.id).run();
  return json({ ok: true });
}

// ---------- Passkeys ----------
// The iPad and iPhone apps make passkeys for oikosly.com (oikosly.com lists the apps under webcredentials), so a
// person can sign in on a new device with Face ID or Touch ID instead of a join code. Every server checks them
// itself: the challenge, oikosly.com's hash in the authenticator data, and the P-256 signature. A passkey is kept as
// an identities row: provider 'passkey', subject = its credential ID (base64url), email = its public key as
// "p256:<x>.<y>" (base64url). Passkeys sync through iCloud Keychain, so the signature counter isn't checked.
// They only work while the family allows them ("passkey" in the hub's allowed_methods, on for new hubs).
const PASSKEY_RP = "oikosly.com";
const PASSKEY_ORIGIN = "https://oikosly.com";
const PASSKEY_MAX = 10;
const PASSKEY_OFF = "Your family hasn't switched on passkeys. A parent can turn them on in More, then Family and sign-in.";
const b64urlOf = (bytes) => {
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// A small CBOR reader: enough for an attestation object and a COSE key.
function cborRead(bytes) {
  let i = 0;
  const need = (n) => {
    if (n < 0 || i + n > bytes.length) throw new Error("cbor");
  };
  const len = (ai) => {
    if (ai < 24) return ai;
    if (ai === 24) { need(1); return bytes[i++]; }
    if (ai === 25) { need(2); const v = (bytes[i] << 8) | bytes[i + 1]; i += 2; return v; }
    if (ai === 26) { need(4); const v = bytes[i] * 16777216 + ((bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3]); i += 4; return v; }
    throw new Error("cbor");
  };
  let depth = 0;
  const item = () => {
    need(1);
    if (++depth > 16) throw new Error("cbor");
    const b = bytes[i++], mt = b >> 5, ai = b & 31;
    let v;
    if (mt === 0) v = len(ai);
    else if (mt === 1) v = -1 - len(ai);
    else if (mt === 2) { const n = len(ai); need(n); v = bytes.slice(i, i + n); i += n; }
    else if (mt === 3) { const n = len(ai); need(n); v = new TextDecoder().decode(bytes.slice(i, i + n)); i += n; }
    else if (mt === 4) { const n = len(ai); if (n > 64) throw new Error("cbor"); v = []; for (let k = 0; k < n; k++) v.push(item()); }
    else if (mt === 5) { const n = len(ai); if (n > 64) throw new Error("cbor"); v = new Map(); for (let k = 0; k < n; k++) { const key = item(); v.set(key, item()); } }
    else if (mt === 7 && ai === 20) v = false;
    else if (mt === 7 && ai === 21) v = true;
    else if (mt === 7 && ai === 22) v = null;
    else throw new Error("cbor");
    depth--;
    return v;
  };
  return item();
}

// Checks authenticator data: made for oikosly.com, with the person present and verified (Face ID, Touch ID or the
// device passcode). With withKey, also reads the new passkey's ID and P-256 public key.
async function passkeyAuthData(bytes, withKey) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 37) return null;
  const rp = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(PASSKEY_RP)));
  if (!sameBytes(bytes.slice(0, 32), rp)) return null;
  const flags = bytes[32];
  if (!(flags & 1) || !(flags & 4)) return null;
  if (!withKey) return { flags };
  if (!(flags & 64) || bytes.length < 55) return null;
  const n = (bytes[53] << 8) | bytes[54];
  if (n < 16 || n > 1023 || bytes.length < 55 + n) return null;
  const credId = bytes.slice(55, 55 + n);
  let k;
  try {
    k = cborRead(bytes.slice(55 + n));
  } catch {
    return null;
  }
  if (!(k instanceof Map) || k.get(1) !== 2 || k.get(3) !== -7 || k.get(-1) !== 1) return null;
  const x = k.get(-2), y = k.get(-3);
  if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) return null;
  return { flags, credId, x, y };
}

function passkeyClientData(b64, type, challenge) {
  try {
    const raw = b64urlBytes(b64);
    const c = JSON.parse(new TextDecoder().decode(raw));
    if (c.type !== type || !challenge || c.challenge !== challenge || c.origin !== PASSKEY_ORIGIN) return null;
    return raw;
  } catch {
    return null;
  }
}

// An ECDSA signature arrives DER-encoded; WebCrypto wants r and s side by side, 32 bytes each.
function derToRawSig(d) {
  try {
    if (d[0] !== 0x30) return null;
    let i = 2;
    if (d[1] & 0x80) i = 2 + (d[1] & 0x7f);
    const int = () => {
      if (d[i++] !== 2) return null;
      const n = d[i++];
      let v = d.slice(i, i + n);
      i += n;
      while (v.length > 32 && v[0] === 0) v = v.slice(1);
      if (v.length > 32 || v.length === 0) return null;
      const o = new Uint8Array(32);
      o.set(v, 32 - v.length);
      return o;
    };
    const r = int(), s = int();
    if (!r || !s) return null;
    const out = new Uint8Array(64);
    out.set(r);
    out.set(s, 32);
    return out;
  } catch {
    return null;
  }
}

async function passkeyVerify(pub, authData, clientRaw, sigDer) {
  const m = /^p256:([\w-]{43})\.([\w-]{43})$/.exec(String(pub || ""));
  const sig = derToRawSig(sigDer);
  if (!m || !sig) return false;
  try {
    const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: m[1], y: m[2], ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientRaw));
    const data = new Uint8Array(authData.length + 32);
    data.set(authData);
    data.set(hash, authData.length);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, data);
  } catch {
    return false;
  }
}

// POST /v1/passkey/options: a challenge for making a passkey for the signed-in person.
async function passkeyOptions(env, me) {
  if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });
  const no = mayLink(me);
  if (no) return no;
  if (!me.household.allowed_methods.includes("passkey")) return err(403, "passkey_off", { message: PASSKEY_OFF });
  const challenge = newToken();
  await flowPut(env, "pk_reg", challenge, me.member.id);
  return json({ ok: true, challenge, rp_id: PASSKEY_RP, user_id: b64urlOf(new TextEncoder().encode(me.member.id)), user_name: me.member.name });
}

// POST /v1/passkeys {challenge, credential_id, client_data_json, attestation_object}: saves a new passkey.
async function passkeyAdd(env, me, request) {
  if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });
  const no = mayLink(me);
  if (no) return no;
  if (!me.household.allowed_methods.includes("passkey")) return err(403, "passkey_off", { message: PASSKEY_OFF });
  const b = await body(request);
  const bad = () => err(400, "passkey_failed", { message: "The passkey couldn't be saved. Try again." });
  const flow = await flowTake(env, "pk_reg", String(b.challenge || ""));
  if (!flow || flow.member_id !== me.member.id) return bad();
  if (!passkeyClientData(b.client_data_json, "webauthn.create", String(b.challenge))) return bad();
  let att;
  try {
    att = cborRead(b64urlBytes(b.attestation_object));
  } catch {
    return bad();
  }
  const ad = att instanceof Map ? await passkeyAuthData(att.get("authData"), true) : null;
  if (!ad) return bad();
  const credId = b64urlOf(ad.credId);
  if (b.credential_id && String(b.credential_id) !== credId) return bad();
  const taken = await env.DB.prepare(
    "SELECT i.member_id FROM identities i JOIN members m ON m.id = i.member_id WHERE i.provider = 'passkey' AND i.subject = ?1 AND m.household_id = ?2 AND m.status != 'removed'"
  )
    .bind(credId, me.household.id)
    .first();
  if (taken && taken.member_id !== me.member.id) return bad();
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM identities WHERE provider = 'passkey' AND member_id = ?1").bind(me.member.id).first();
  if (!taken && n.n >= PASSKEY_MAX) return err(409, "too_many_passkeys", { message: "You have " + PASSKEY_MAX + " passkeys already. Remove one first." });
  if (!taken) {
    await env.DB.prepare("INSERT INTO identities(id, member_id, provider, subject, email) VALUES (?1, ?2, 'passkey', ?3, ?4)")
      .bind(id("id"), me.member.id, credId, "p256:" + b64urlOf(ad.x) + "." + b64urlOf(ad.y))
      .run();
  }
  return passkeyList(env, me);
}

async function passkeyList(env, me) {
  const rows = (await env.DB.prepare("SELECT id, created_at FROM identities WHERE provider = 'passkey' AND member_id = ?1 ORDER BY created_at").bind(me.member.id).all()).results;
  return json({ ok: true, available: true, passkeys: rows });
}

async function passkeyRemove(env, me, pid) {
  const no = await keepsAdmin(env, me, "passkey", pid);
  if (no) return no;
  await env.DB.prepare("DELETE FROM identities WHERE id = ?1 AND provider = 'passkey' AND member_id = ?2").bind(pid, me.member.id).run();
  return passkeyList(env, me);
}

// POST /v1/passkey/nonce: a one-time challenge for the next passkey sign-in.
async function passkeyNonce(env, request) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "passkey:" + ip, 60, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  const challenge = newToken();
  await flowPut(env, "pk_auth", challenge);
  return json({ ok: true, challenge, rp_id: PASSKEY_RP });
}

// POST /v1/auth/passkey {challenge, credential_id, client_data_json, authenticator_data, signature}: signs in.
async function passkeySignIn(env, request, hosted) {
  const b = await body(request);
  const failed = () => err(401, "passkey_failed", { message: "That passkey didn't work. Try again, or join with a code." });
  const challenge = String(b.challenge || "");
  if (!(await flowTake(env, "pk_auth", challenge))) return failed();
  const clientRaw = passkeyClientData(b.client_data_json, "webauthn.get", challenge);
  if (!clientRaw) return failed();
  let authData, sig;
  try {
    authData = b64urlBytes(b.authenticator_data);
    sig = b64urlBytes(b.signature);
  } catch {
    return failed();
  }
  if (!(await passkeyAuthData(authData, false))) return failed();
  const row = await env.DB.prepare(
    "SELECT i.email AS pub, m.* FROM identities i JOIN members m ON m.id = i.member_id WHERE i.provider = 'passkey' AND i.subject = ?1 AND m.status = 'active'"
  )
    .bind(String(b.credential_id || ""))
    .first();
  if (!row) return err(404, "passkey_not_found", { message: "This passkey isn't for anyone in a hub here. Sign in another way, then add a passkey in Settings." });
  if (!(await passkeyVerify(row.pub, authData, clientRaw, sig))) return failed();
  return accountSignIn(env, request, hosted, "passkey", String(b.credential_id), row.pub, b);
}

// ---------- iCloud: taking access away from removed people ----------
// In iCloud the hub is shared with each family member's own Apple Account. Every request from the app says which
// iCloud user the device is (x-oikosly-icloud-user, its CloudKit user record name), and the hub notes which person
// signed in from it. The organizer's devices ask GET /v1/icloud/revoke for iCloud users whose people have all been
// removed, and take them off the family's iCloud share. Only used when this file runs in the apps (env.STORAGE).
let icloudUsersReady = false;
const icloudSeen = new Set();
async function ensureIcloudUsers(env) {
  if (icloudUsersReady) return;
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS icloud_users (user_record TEXT NOT NULL, member_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')), PRIMARY KEY (user_record, member_id))"
  ).run();
  icloudUsersReady = true;
}

async function noteIcloudUser(env, request, me) {
  const u = String(request.headers.get("x-oikosly-icloud-user") || "");
  if (!u || u.length > 200 || !/^[\w.:-]+$/.test(u)) return;
  const k = u + "|" + me.member.id;
  if (icloudSeen.has(k)) return;
  await ensureIcloudUsers(env);
  await env.DB.prepare("INSERT OR IGNORE INTO icloud_users(user_record, member_id) VALUES (?1, ?2)").bind(u, me.member.id).run();
  icloudSeen.add(k);
}

async function icloudRevokeList(env) {
  await ensureIcloudUsers(env);
  const rows = (
    await env.DB.prepare(
      `SELECT DISTINCT user_record FROM icloud_users WHERE user_record NOT IN (
         SELECT u.user_record FROM icloud_users u JOIN members m ON m.id = u.member_id WHERE m.status != 'removed')`
    ).all()
  ).results;
  return json({ revoke: rows.map((r) => r.user_record) });
}

// ---------- Hub IDs and the hub registry ----------
// Every hub gets a short ID like OIK-7K3P-Q9XD when it's made. It stays the same when the hub moves
// (test server, the family's own Cloudflare, iCloud) or is exported and imported, so Oikosly can tell hubs apart.
// Each hub tells the Oikosly registry on api.oikosly.com only its ID, its name and the date it was made.
const HUB_CODE_CHARS = "23456789ABCDEFGHJKMNPQRSTVWXYZ"; // no 0, 1, I, L, O or U, so it reads aloud cleanly
const REGISTRY_URL = "https://api.oikosly.com/v1/registry";

function newHubCode() {
  let out = "";
  while (out.length < 8) {
    for (const b of crypto.getRandomValues(new Uint8Array(16))) {
      if (b < 240 && out.length < 8) out += HUB_CODE_CHARS[b % 30];
    }
  }
  return "OIK-" + out.slice(0, 4) + "-" + out.slice(4);
}

function cleanHubCode(raw) {
  let c = String(raw || "").toUpperCase().replace(/[^0-9A-Z]/g, "");
  if (c.startsWith("OIK")) c = c.slice(3);
  if (c.length !== 8 || [...c].some((ch) => !HUB_CODE_CHARS.includes(ch))) return null;
  return "OIK-" + c.slice(0, 4) + "-" + c.slice(4);
}

let hubCodesReady = false;
async function ensureHubCodes(env, hosted) {
  if (hubCodesReady) return;
  const cols = (await env.DB.prepare("PRAGMA table_info(households)").all()).results.map((r) => r.name);
  if (!cols.includes("hub_code")) await env.DB.prepare("ALTER TABLE households ADD COLUMN hub_code TEXT").run();
  if (!cols.includes("registered")) await env.DB.prepare("ALTER TABLE households ADD COLUMN registered INTEGER NOT NULL DEFAULT 0").run();
  await env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS households_hub_code ON households(hub_code)").run();
  if (hosted) {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS hub_registry (
         hub_code TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL, storage TEXT NOT NULL DEFAULT '',
         first_seen TEXT NOT NULL DEFAULT (datetime('now')), last_seen TEXT NOT NULL DEFAULT (datetime('now')))`
    ).run();
  }
  hubCodesReady = true;
}

// Gives a hub made before Hub IDs existed its ID. Returns the hub's ID.
async function hubCodeFor(env, hid) {
  const r = await env.DB.prepare("SELECT hub_code FROM households WHERE id = ?1").bind(hid).first();
  if (!r) return "";
  if (r.hub_code) return r.hub_code;
  for (let i = 0; i < 5; i++) {
    const code = newHubCode();
    try {
      await env.DB.prepare("UPDATE households SET hub_code = ?1 WHERE id = ?2 AND hub_code IS NULL").bind(code, hid).run();
      const again = await env.DB.prepare("SELECT hub_code FROM households WHERE id = ?1").bind(hid).first();
      if (again && again.hub_code) return again.hub_code;
    } catch {}
  }
  return "";
}

// Test server hubs go straight into the registry.
async function registerHere(env, hid, storage) {
  const code = await hubCodeFor(env, hid);
  const h = await env.DB.prepare("SELECT name, created_at FROM households WHERE id = ?1").bind(hid).first();
  if (!code || !h) return;
  await env.DB.prepare(
    `INSERT INTO hub_registry(hub_code, name, created_at, storage) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(hub_code) DO UPDATE SET name = excluded.name, storage = excluded.storage, last_seen = datetime('now')`
  )
    .bind(code, h.name, h.created_at || sqlTime(Date.now()), storage)
    .run();
  await env.DB.prepare("UPDATE households SET registered = 1 WHERE id = ?1").bind(hid).run();
}

// A hub on a family's own server tells the Oikosly registry its ID, name and the date it was made. Nothing else.
async function reportHub(env, hid, origin = "") {
  const code = await hubCodeFor(env, hid);
  const h = await env.DB.prepare("SELECT name, created_at FROM households WHERE id = ?1").bind(hid).first();
  if (!code || !h) return false;
  // Where the hub lives, so a hub link (oikosly.com/h/OIK-...) can find a family's own server. Not for iCloud.
  const server = OWN_KIND === "own" && /^https:\/\/[a-z0-9.-]+$/i.test(origin) ? origin : null;
  try {
    const r = await fetch(REGISTRY_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ hub_code: code, name: h.name, created_at: isoOut(h.created_at), storage: OWN_KIND, server }),
      signal: AbortSignal.timeout(4000),
    });
    if (!r.ok) return false;
    await env.DB.prepare("UPDATE households SET registered = 1 WHERE id = ?1").bind(hid).run();
    return true;
  } catch {
    return false;
  }
}

// POST /v1/registry {hub_code, name, created_at, storage} (api.oikosly.com only): a hub on a family's own
// server or in iCloud adds itself to the list. Only these three facts are kept.
async function registryAdd(env, request) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "registry:" + ip, 20, 3600)) return err(429, "too_many");
  const b = await body(request);
  const code = cleanHubCode(b.hub_code);
  const name = cleanName(b.name);
  if (!code) return err(400, "bad_hub_code");
  if (!name) return err(400, "name_needed");
  const ms = Date.parse(String(b.created_at || ""));
  const created = Number.isFinite(ms) && ms > Date.UTC(2026, 0, 1) && ms < Date.now() + DAY_MS ? sqlTime(ms) : sqlTime(Date.now());
  const storage = b.storage === "icloud" ? "icloud" : "own";
  let server = null;
  if (storage === "own" && b.server) {
    try {
      const u = new URL(String(b.server));
      if (u.protocol === "https:" && !u.port && u.pathname === "/" && !HOSTED_HOSTS.includes(u.hostname)) server = u.origin;
    } catch {}
  }
  // A hub that already says where it lives keeps that address unless the new report comes from the same place.
  const had = await env.DB.prepare("SELECT storage, server FROM hub_registry WHERE hub_code = ?1").bind(code).first();
  if (had && had.storage === "test") return err(409, "hub_code_taken");
  await env.DB.prepare(
    `INSERT INTO hub_registry(hub_code, name, created_at, storage, server) VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(hub_code) DO UPDATE SET name = excluded.name, storage = excluded.storage, server = excluded.server, last_seen = datetime('now')`
  )
    .bind(code, name, created, storage, server)
    .run();
  return json({ ok: true });
}

// opts.kind: "app" (phones, iPads) or "tv" (only ever made by a code from a phone or iPad). opts.name: the device's name.
async function startSession(env, memberId, request, opts = {}) {
  const token = newToken();
  const name = cleanName(opts.name || request.headers.get("x-oikosly-device-name") || "") || null;
  await env.DB.prepare("INSERT INTO sessions(token_hash, member_id, device, last_seen, kind, name) VALUES (?1, ?2, ?3, datetime('now'), ?4, ?5)")
    .bind(await sha(token), memberId, deviceFrom(request), opts.kind === "tv" ? "tv" : "app", name)
    .run();
  return token;
}

function parseList(s) {
  try {
    const v = JSON.parse(s || "[]");
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

// What the apps learn about a hub. expires_at is only set on the test server.
function hhOut(row, hosted) {
  const exp = row.expires_at || null;
  const ms = parseSql(exp);
  const out = {
    id: row.id,
    hub_code: row.hub_code || "",
    name: row.name,
    tz: row.tz || "",
    allowed_methods: parseList(row.allowed_methods),
    server: hosted ? "test" : OWN_KIND,
    expires_at: exp ? isoOut(exp) : null,
    days_left: null,
    expired: false,
  };
  if (exp) {
    out.days_left = Math.max(0, Math.ceil((ms - Date.now()) / DAY_MS));
    out.expired = ms <= Date.now();
  }
  return out;
}

async function loadHousehold(env, hid, hosted) {
  const hh = await env.DB.prepare("SELECT id, hub_code, name, tz, allowed_methods, expires_at FROM households WHERE id = ?1").bind(hid).first();
  if (hh && !hh.hub_code) hh.hub_code = await hubCodeFor(env, hid);
  return hh ? hhOut(hh, hosted) : null;
}

// Who is calling? Returns {member, household, tokenHash} or null.
async function whoami(env, request, hosted) {
  const t = tokenFrom(request);
  if (!t) return null;
  const h = await sha(t);
  const row = await env.DB.prepare(
    `SELECT m.id, m.household_id, m.name, m.role, m.is_owner, m.status, m.color, m.teen, m.may_link, m.remove_at,
            s.kind AS s_kind, s.last_seen AS s_seen,
            hh.name AS hh_name, hh.tz AS hh_tz, hh.allowed_methods AS hh_methods, hh.expires_at AS hh_expires,
            hh.hub_code AS hh_code, hh.registered AS hh_registered
       FROM sessions s JOIN members m ON m.id = s.member_id JOIN households hh ON hh.id = m.household_id
      WHERE s.token_hash = ?1`
  )
    .bind(h)
    .first();
  if (!row || row.status === "removed") return null;
  if (removalDue(row)) {
    await finishDueRemovals(env, row.household_id);
    return null;
  }
  // A TV nobody has used for 90 days signs in again.
  if (row.s_kind === "tv" && parseSql(row.s_seen) < Date.now() - TV_IDLE_DAYS * DAY_MS) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1").bind(h).run();
    return null;
  }
  // last_seen is kept to the minute, so a busy app doesn't write on every request.
  if (!(parseSql(row.s_seen) > Date.now() - 60e3)) await env.DB.prepare("UPDATE sessions SET last_seen = datetime('now') WHERE token_hash = ?1").bind(h).run();
  return {
    tokenHash: h,
    kind: row.s_kind || "app",
    member: {
      id: row.id,
      name: row.name,
      role: row.role,
      is_owner: !!row.is_owner,
      status: row.status,
      color: row.color || "",
      teen: !!row.teen,
      may_link: !!row.may_link,
      removing_at: row.remove_at ? isoOut(row.remove_at) : null,
    },
    household: hhOut(
      { id: row.household_id, hub_code: row.hh_code || (await hubCodeFor(env, row.household_id)), name: row.hh_name, tz: row.hh_tz, allowed_methods: row.hh_methods, expires_at: row.hh_expires },
      hosted
    ),
    registered: !!row.hh_registered,
  };
}

// Has this device's hub moved to another server? (Its sign-in was carried over, so the app just switches.)
async function movedTo(env, request) {
  const t = tokenFrom(request);
  if (!t) return null;
  const row = await env.DB.prepare("SELECT moved_to FROM moved WHERE token_hash = ?1").bind(await sha(t)).first();
  return row ? row.moved_to : null;
}

// Sign-in methods this server can actually offer.
function availableMethods(env) {
  const m = ["code"];
  if (env.MICROSOFT_CLIENT_ID) m.push("microsoft");
  m.push("apple"); // Sign in with Apple runs in the apps, so every server can check it
  m.push("google"); // so does Sign in with Google (Oikosly's own Google clients)
  m.push("passkey"); // so do passkeys
  if (env.EMAIL_SENDER_READY) m.push("email");
  if (accessConf(env)) m.push("cloudflare_access");
  return m;
}

async function nextColor(env, householdId) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM members WHERE household_id = ?1").bind(householdId).first();
  return COLORS[(r?.n || 0) % COLORS.length];
}

function memberOut(m) {
  return { id: m.id, name: m.name, role: m.role, is_owner: !!m.is_owner, status: m.status, color: m.color || "" };
}

async function householdCount(env) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM households").first();
  return r?.n || 0;
}

// ---------- test server codes ----------

async function findServerCode(env, raw) {
  const code = cleanCode(raw);
  if (code.length !== 8) return null;
  return env.DB.prepare("SELECT * FROM server_codes WHERE code = ?1 AND uses_left > 0 AND (expires_at IS NULL OR expires_at > datetime('now'))")
    .bind(code)
    .first();
}

function useCodeStmts(env, sc, householdId, kind) {
  return [
    env.DB.prepare("UPDATE server_codes SET uses_left = uses_left - 1 WHERE code = ?1").bind(sc.code),
    env.DB.prepare("INSERT INTO server_code_uses(id, code, household_id, kind, days) VALUES (?1, ?2, ?3, ?4, ?5)").bind(id("cu"), sc.code, householdId, kind, sc.days),
  ];
}

// ---------- v3 sign-in (Dec 11, 2026) ----------
// Account first: a person signs in with Apple, Google, an emailed code (Cloudflare Access, not in iCloud) or a
// passkey before they create or join a hub, and the same sign-in opens every hub they belong to. Sign-ins are kept
// in each hub. On the test server one sign-in can be in several hubs, so signing in can end in a hub picker.
//
//   Signing in with an account that isn't in any hub here returns an account_ticket (30 minutes, one use). The app
//   passes it to POST /v1/households (create a hub) or POST /v1/join (with a parent's invite code) to link it.
//   POST /v1/auth/pick {account_ticket, household_id}     choose a hub when one sign-in is in several here
//
// Parents: every parent has the same admin. Admin needs two ways in: two sign-ins, or one sign-in plus a recovery
// code. A parent who joined with a code sees the hub right away; admin unlocks once they add a sign-in.
//   POST /v1/invites {name}                 8-letter code for a new parent, one use, 7 days; every parent is alerted
//   DELETE /v1/members/:id (a parent)       takes effect after 3 days; POST /v1/members/:id/keep undoes it
//   POST /v1/members/:id/restore            8-letter code that signs that person back in (one use, 24 hours)
//   GET  /v1/alerts                         parents: invites used, removals, locked kid numbers, restores
//
// Kids: a parent adds a kid by name and the server makes the kid's 6-digit number (shown once, kept hashed).
//   POST /v1/kids {name, teen?, until?}     until: "1d", "7d", "30d", "90d", a date (YYYY-MM-DD) or none
//   POST /v1/members/:id/number {until?}    a new number (the old one stops working)
//   POST /v1/members/:id/unlock             after 10 wrong tries a number locks until a parent unlocks it
//   PATCH /v1/members/:id                   also takes teen, may_link, kid_email (13+ only), number_off, until
//   GET  /v1/hubs/:hub_code/people          the names on the hub link's sign-in screen (kids with a number)
//   POST /v1/auth/number {hub_code, member_id, number}     a kid signs in with their number
//   POST /v1/me/number-off                  a kid who has added a sign-in turns their own number off
//
// Devices: every sign-in is a device with a name. TVs are signed in by a phone or iPad and never get admin.
//   POST /v1/tv/code {tv_name}              signed in on a phone or iPad (kids too): one-use code, 10 minutes
//   POST /v1/join {code}                    with that code, on the TV: signs the TV in as that person
//   GET  /v1/devices, DELETE /v1/devices/:id   admin sees everyone's devices; others see their own
//   A TV nobody has used for 90 days has to be signed in again.
//
// Directory: GET /v1/directory/:hub_code (test server only) says where a hub lives (test server, a family's own
// server address, or iCloud). It keeps the hub's ID, name, date made and where it lives, never people or emails.

const ACCT_TTL = 1800;
const FLOW_MAX_TTL = 3600;
const INVITE_DAYS = 7;
const RESTORE_HOURS = 24;
const TV_CODE_MINUTES = 10;
const TV_IDLE_DAYS = 90;
const PARENT_REMOVE_DAYS = 3;
const ACCOUNT_PROVIDERS = ["apple", "google", "passkey", "cloudflare_access", "microsoft"];
const PIN_SOFT_MISSES = 5;
const PIN_LOCK_MISSES = 10;

let v3Ready = false;
async function ensureV3(env, hosted) {
  if (v3Ready) return;
  const colsOf = async (t) => (await env.DB.prepare(`PRAGMA table_info(${t})`).all()).results.map((r) => r.name);
  const add = async (t, have, col, def) => {
    if (!have.includes(col)) await env.DB.prepare(`ALTER TABLE ${t} ADD COLUMN ${col} ${def}`).run();
  };
  const m = await colsOf("members");
  for (const [c, d] of [
    ["pin_hash", "TEXT"],
    ["pin_salt", "TEXT"],
    ["pin_until", "TEXT"],
    ["pin_off", "INTEGER NOT NULL DEFAULT 0"],
    ["pin_misses", "INTEGER NOT NULL DEFAULT 0"],
    ["pin_wait_until", "INTEGER NOT NULL DEFAULT 0"],
    ["pin_locked", "INTEGER NOT NULL DEFAULT 0"],
    ["teen", "INTEGER NOT NULL DEFAULT 0"],
    ["may_link", "INTEGER NOT NULL DEFAULT 0"],
    ["kid_email", "TEXT"],
    ["remove_at", "TEXT"],
    ["remove_by", "TEXT"],
  ])
    await add("members", m, c, d);
  const s = await colsOf("sessions");
  await add("sessions", s, "kind", "TEXT NOT NULL DEFAULT 'app'");
  await add("sessions", s, "name", "TEXT");
  const j = await colsOf("join_codes");
  await add("join_codes", j, "purpose", "TEXT");
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE, kind TEXT NOT NULL, text TEXT NOT NULL, about TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')))"
  ).run();
  if (hosted) {
    // The test server holds many hubs, and one sign-in can be in several of them: one row per person per hub.
    const t = await env.DB.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'identities'").first();
    if (t && /UNIQUE\s*\(\s*provider\s*,\s*subject\s*\)/i.test(t.sql)) {
      await env.DB.batch([
        env.DB.prepare(
          "CREATE TABLE identities_v3 (id TEXT PRIMARY KEY, member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE, provider TEXT NOT NULL, subject TEXT NOT NULL, email TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(provider, subject, member_id))"
        ),
        env.DB.prepare("INSERT INTO identities_v3(id, member_id, provider, subject, email, created_at) SELECT id, member_id, provider, subject, email, created_at FROM identities"),
        env.DB.prepare("DROP TABLE identities"),
        env.DB.prepare("ALTER TABLE identities_v3 RENAME TO identities"),
      ]);
    }
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS identities_subject ON identities(provider, subject)").run();
    await ensureHubCodes(env, true);
    const r = await colsOf("hub_registry");
    if (r.length) await add("hub_registry", r, "server", "TEXT");
  }
  v3Ready = true;
}

// ----- account tickets -----

async function accountTicket(env, provider, subject, email) {
  const t = newToken();
  await flowPut(env, "acct", t, null, JSON.stringify({ provider, subject: String(subject), email: email || null }));
  return t;
}

async function takeAccount(env, ticket) {
  const f = await flowTake(env, "acct", String(ticket || ""), ACCT_TTL);
  if (!f) return null;
  try {
    const a = JSON.parse(f.nonce);
    return a && ACCOUNT_PROVIDERS.includes(a.provider) && a.subject ? a : null;
  } catch {
    return null;
  }
}

// Links an account sign-in to a member. One person per sign-in in each hub.
async function linkAccount(env, memberId, householdId, a) {
  const taken = await env.DB.prepare(
    "SELECT i.member_id FROM identities i JOIN members m ON m.id = i.member_id WHERE i.provider = ?1 AND i.subject = ?2 AND m.household_id = ?3 AND m.status != 'removed'"
  )
    .bind(a.provider, a.subject, householdId)
    .first();
  if (taken && taken.member_id !== memberId) return false;
  if (taken) return true;
  const stmts = [];
  if (a.provider !== "passkey") stmts.push(env.DB.prepare("DELETE FROM identities WHERE provider = ?1 AND member_id = ?2").bind(a.provider, memberId));
  stmts.push(
    env.DB.prepare("INSERT INTO identities(id, member_id, provider, subject, email) VALUES (?1, ?2, ?3, ?4, ?5)").bind(id("id"), memberId, a.provider, a.subject, a.email || null)
  );
  await env.DB.batch(stmts);
  return true;
}

const METHOD_OF = { apple: "apple", google: "google", passkey: "passkey", cloudflare_access: "cloudflare_access", microsoft: "microsoft" };

// Every hub here that this sign-in opens (people who are active and whose family allows the method).
async function hubsFor(env, provider, subject, hosted) {
  const rows = (
    await env.DB.prepare(
      `SELECT m.*, i.email AS acct_email FROM identities i JOIN members m ON m.id = i.member_id
        WHERE i.provider = ?1 AND i.subject = ?2 AND m.status = 'active' ORDER BY m.created_at`
    )
      .bind(provider, String(subject))
      .all()
  ).results;
  const out = [];
  let off = 0;
  for (const m of rows) {
    if (removalDue(m)) continue;
    const hh = await loadHousehold(env, m.household_id, hosted);
    if (!hh) continue;
    if (!hh.allowed_methods.includes(METHOD_OF[provider])) {
      off++;
      continue;
    }
    out.push({ m, hh });
  }
  return { list: out, off };
}

const OFF_MESSAGES = { apple: APPLE_OFF, google: GOOGLE_OFF, passkey: PASSKEY_OFF };

// The end of every account sign-in: one hub signs straight in, several ask which, none hands back a ticket.
async function accountSignIn(env, request, hosted, provider, subject, email, b = {}) {
  const { list, off } = await hubsFor(env, provider, subject, hosted);
  if (!list.length) {
    if (off) return err(403, provider + "_off", { message: OFF_MESSAGES[provider] || "Your family hasn't switched on this sign-in." });
    const ticket = await accountTicket(env, provider, subject, email);
    return err(404, provider + "_not_linked", {
      message: "This sign-in isn't in a hub yet. Create a hub, or type the invite code a parent gave you.",
      account_ticket: ticket,
      account: { provider, email: email || null },
      hubs: [],
    });
  }
  const hubs = list.map(({ m, hh }) => ({ household_id: hh.id, hub_code: hh.hub_code, name: hh.name, member_name: m.name, role: m.role, expired: hh.expired }));
  if (list.length > 1 && !b.household_id) {
    return json({ ok: true, pick: true, hubs, account_ticket: await accountTicket(env, provider, subject, email), account: { provider, email: email || null } });
  }
  const hit = b.household_id ? list.find((x) => x.hh.id === b.household_id) : list[0];
  if (!hit) return err(404, "hub_not_found", { message: "That hub isn't one of yours." });
  const token = await startSession(env, hit.m.id, request, { name: b.device_name });
  return json({ ok: true, token, pending: false, linked: true, member: memberOut(hit.m), household: hit.hh, hubs });
}

// POST /v1/auth/pick {account_ticket, household_id}
async function authPick(env, request, hosted) {
  const b = await body(request);
  const a = await takeAccount(env, b.account_ticket);
  if (!a) return err(401, "ticket_expired", { message: "That sign-in took too long. Sign in again." });
  if (!b.household_id) return err(400, "household_needed");
  return accountSignIn(env, request, hosted, a.provider, a.subject, a.email, b);
}

// ----- ways in and admin -----

async function waysIn(env, memberId) {
  const r = await env.DB.prepare(
    `SELECT COUNT(DISTINCT CASE WHEN provider = 'passkey' THEN 'passkey:' || subject ELSE provider END) AS n FROM identities WHERE member_id = ?1 AND provider IN ('apple','google','passkey','cloudflare_access','microsoft')`
  )
    .bind(memberId)
    .first();
  const accounts = r?.n || 0;
  const recovery = await hasRecovery(env, memberId);
  return { accounts, recovery, total: accounts + (recovery ? 1 : 0) };
}

// Admin: an active parent on a phone or iPad (not a TV), with an account sign-in and two ways in.
async function adminState(env, me) {
  if (me.member.role !== "parent" || me.member.status !== "active") return { admin: false, reason: "parents_only" };
  if (me.kind === "tv") return { admin: false, reason: "not_on_tv" };
  const w = await waysIn(env, me.member.id);
  if (w.accounts < 1) return { admin: false, reason: "add_sign_in", ways: w };
  if (w.total < 2) return { admin: false, reason: "second_way_in", ways: w };
  return { admin: true, ways: w };
}

const ADMIN_MESSAGES = {
  parents_only: "Only parents can do that.",
  not_on_tv: "Family and sign-in changes are made on a phone or iPad, not on a TV.",
  add_sign_in: "Add Apple, Google, email or a passkey to your account to unlock admin.",
  second_way_in: "Add a second sign-in or save a recovery code to unlock admin.",
};

// Removing a sign-in can't leave a hub with no parent who can manage it.
async function keepsAdmin(env, me, provider, passkeyId) {
  const tv = notOnTv(me);
  if (tv) return tv;
  const st = await adminState(env, me);
  if (!st.admin) return null;
  const q = passkeyId
    ? env.DB.prepare("SELECT COUNT(*) AS n FROM identities WHERE id = ?1 AND provider = 'passkey' AND member_id = ?2").bind(passkeyId, me.member.id)
    : env.DB.prepare("SELECT COUNT(*) AS n FROM identities WHERE provider = ?1 AND member_id = ?2").bind(provider, me.member.id);
  if (!((await q.first())?.n > 0)) return null;
  const left = { accounts: st.ways.accounts - 1, total: st.ways.total - 1 };
  if (left.accounts >= 1 && left.total >= 2) return null;
  const others = (await env.DB.prepare("SELECT id FROM members WHERE household_id = ?1 AND role = 'parent' AND status = 'active' AND id != ?2 AND remove_at IS NULL").bind(me.household.id, me.member.id).all()).results;
  for (const o of others) {
    const w = await waysIn(env, o.id);
    if (w.accounts >= 1 && w.total >= 2) return null;
  }
  return err(409, "last_admin", { message: "You're the only parent who can manage this hub. Add another sign-in first, then remove this one." });
}

async function needAdmin(env, me) {
  const s = await adminState(env, me);
  if (s.admin) return null;
  return err(403, s.reason === "parents_only" ? "parents_only" : "admin_locked", { reason: s.reason, message: ADMIN_MESSAGES[s.reason] });
}

// Sign-in changes (adding Apple, a passkey, a recovery code...) are never made from a TV.
function notOnTv(me) {
  return me.kind === "tv" ? err(403, "not_on_tv", { message: ADMIN_MESSAGES.not_on_tv }) : null;
}

// Kids add an account sign-in themselves at 13 and up, or younger when a parent allows it.
function mayLink(me) {
  if (me.kind === "tv") return err(403, "not_on_tv", { message: ADMIN_MESSAGES.not_on_tv });
  if (me.member.role === "kid" && !me.member.teen && !me.member.may_link) {
    return err(403, "ask_a_parent", { message: "Ask a parent to let you add a sign-in." });
  }
  return null;
}

// ----- alerts -----

async function addAlert(env, hid, kind, text, about = null) {
  await env.DB.prepare("INSERT INTO alerts(id, household_id, kind, text, about) VALUES (?1, ?2, ?3, ?4, ?5)").bind(id("al"), hid, kind, text.slice(0, 300), about).run();
}

async function listAlerts(env, me, url) {
  if (me.member.role !== "parent") return err(403, "parents_only");
  await env.DB.prepare("DELETE FROM alerts WHERE household_id = ?1 AND created_at < datetime('now', '-60 days')").bind(me.household.id).run();
  const since = url.searchParams.get("since");
  const rows = (
    await env.DB.prepare(
      `SELECT id, kind, text, about, created_at FROM alerts WHERE household_id = ?1 ${since ? "AND created_at > ?2" : ""} ORDER BY created_at DESC LIMIT 50`
    )
      .bind(...(since ? [me.household.id, sqlTime(Date.parse(since) || 0)] : [me.household.id]))
      .all()
  ).results;
  return json({ alerts: rows.map((r) => ({ ...r, created_at: isoOut(r.created_at) })) });
}

// ----- parents: invites, removal with undo, restore -----

async function oneUseCode(env, hid, { role, name, by, memberId = null, purpose, ms }) {
  const expires = sqlTime(Date.now() + ms);
  for (let i = 0; i < 6; i++) {
    const code = randomCode(8);
    try {
      await env.DB.prepare(
        "INSERT INTO join_codes(code, household_id, role, name, needs_approval, uses_left, created_by, expires_at, member_id, purpose) VALUES (?1, ?2, ?3, ?4, 0, 1, ?5, ?6, ?7, ?8)"
      )
        .bind(code, hid, role, name || null, by, expires, memberId, purpose)
        .run();
      return { code, expires_at: isoOut(expires) };
    } catch {}
  }
  return null;
}

// POST /v1/invites {name}: a named, one-use parent invite that lasts 7 days.
async function createInvite(env, me, request) {
  const no = await needAdmin(env, me);
  if (no) return no;
  if (await limited(env, "invites:" + me.household.id, 20, 3600)) return err(429, "too_many", { message: "Too many invites. Wait a bit and try again." });
  const b = await body(request);
  const name = cleanName(b.name);
  if (!name) return err(400, "name_needed", { message: "Type the new parent's name." });
  const c = await oneUseCode(env, me.household.id, { role: "parent", name, by: me.member.id, purpose: "invite", ms: INVITE_DAYS * DAY_MS });
  if (!c) return err(500, "try_again");
  await addAlert(env, me.household.id, "invite_made", `${me.member.name} made an invite for ${name} to join as a parent.`);
  return json({ ok: true, code: fmtCode(c.code), raw_code: c.code, name, role: "parent", expires_at: c.expires_at });
}

async function activeParents(env, hid, exceptId = "") {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM members WHERE household_id = ?1 AND role = 'parent' AND status = 'active' AND remove_at IS NULL AND id != ?2")
    .bind(hid, exceptId)
    .first();
  return r?.n || 0;
}

const removalDue = (m) => !!m.remove_at && parseSql(m.remove_at) <= Date.now();

async function finishRemoval(env, memberId) {
  await ensureRecovery(env);
  await env.DB.batch([
    env.DB.prepare("UPDATE members SET status = 'removed', remove_at = NULL WHERE id = ?1").bind(memberId),
    env.DB.prepare("DELETE FROM sessions WHERE member_id = ?1").bind(memberId),
    env.DB.prepare("DELETE FROM identities WHERE member_id = ?1").bind(memberId),
    env.DB.prepare("DELETE FROM recovery_codes WHERE member_id = ?1").bind(memberId),
    env.DB.prepare("DELETE FROM join_codes WHERE member_id = ?1").bind(memberId),
  ]);
}

async function finishDueRemovals(env, hid) {
  const due = (
    await env.DB.prepare("SELECT id, name FROM members WHERE household_id = ?1 AND remove_at IS NOT NULL AND remove_at <= datetime('now') AND status != 'removed'")
      .bind(hid)
      .all()
  ).results;
  for (const m of due) {
    await finishRemoval(env, m.id);
    await addAlert(env, hid, "parent_removed", `${m.name} is no longer a parent in this hub.`, m.id);
  }
}

// POST /v1/members/:id/keep: undoes a parent's removal during its 3 days.
async function keepMember(env, me, memberId) {
  const no = await needAdmin(env, me);
  if (no) return no;
  if (memberId === me.member.id) return err(400, "ask_another_parent", { message: "Another parent has to undo your removal." });
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2 AND status = 'active' AND remove_at IS NOT NULL").bind(memberId, me.household.id).first();
  if (!m) return err(404, "not_found");
  await env.DB.prepare("UPDATE members SET remove_at = NULL, remove_by = NULL WHERE id = ?1").bind(memberId).run();
  await addAlert(env, me.household.id, "removal_undone", `${me.member.name} stopped ${m.name}'s removal.`, memberId);
  return json({ ok: true });
}

// POST /v1/members/:id/restore: a one-use code (24 hours) that signs that person back in on a new device.
async function restoreMember(env, me, memberId) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2 AND status = 'active'").bind(memberId, me.household.id).first();
  if (!m) return err(404, "not_found");
  const c = await oneUseCode(env, me.household.id, { role: m.role, name: m.name, by: me.member.id, memberId, purpose: "restore", ms: RESTORE_HOURS * 3600e3 });
  if (!c) return err(500, "try_again");
  await addAlert(env, me.household.id, "restore_made", `${me.member.name} made a sign-in code for ${m.name}.`, memberId);
  return json({ ok: true, code: fmtCode(c.code), raw_code: c.code, expires_at: c.expires_at });
}

// ----- kids: 6-digit numbers -----

function easyNumber(n) {
  if (/^(\d)\1{5}$/.test(n)) return true; // 000000, 111111
  const d = [...n].map(Number);
  const steps = d.slice(1).map((x, i) => (x - d[i] + 10) % 10);
  if (steps.every((s) => s === 1) || steps.every((s) => s === 9)) return true; // 123456, 654321, 890123
  if (/^(\d\d)\1\1$/.test(n) || /^(\d\d\d)\1$/.test(n)) return true; // 121212, 123123
  if (/^(\d)\1(\d)\2(\d)\3$/.test(n)) return true; // 112233
  if (/^(\d)(\d)(\d)\3\2\1$/.test(n)) return true; // 123321
  if (/^(19|20)\d\d$/.test(n.slice(2)) && /^(0[1-9]|1[0-2])$/.test(n.slice(0, 2))) return true; // MMYYYY
  if (/^(19|20)\d\d(0[1-9]|1[0-2])$/.test(n)) return true; // YYYYMM
  return ["159753", "147258", "258369", "369258", "852456", "456852", "520520", "696969", "131313", "007007", "102030", "010203", "246810", "135790", "112358"].includes(n);
}

function newNumber() {
  for (;;) {
    const b = crypto.getRandomValues(new Uint32Array(1))[0];
    if (b >= 4294000000) continue; // keep it even across 000000-999999
    const n = String(b % 1000000).padStart(6, "0");
    if (!easyNumber(n)) return n;
  }
}

const pinHash = (salt, n) => sha("kid-number:" + salt + ":" + n);

// until: none, 1d, 7d, 30d, 90d, or a date (YYYY-MM-DD, the end of that day in the hub's time zone is close enough).
function untilFrom(raw) {
  const s = String(raw ?? "none").trim().toLowerCase();
  if (!s || s === "none" || s === "null") return { ok: true, value: null };
  const m = s.match(/^(\d+)d$/);
  if (m && [1, 7, 30, 90].includes(Number(m[1]))) return { ok: true, value: sqlTime(Date.now() + Number(m[1]) * DAY_MS) };
  const dm = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (dm) {
    const ms = Date.UTC(+dm[1], +dm[2] - 1, +dm[3], 23, 59, 59);
    if (Number.isFinite(ms) && ms > Date.now() && ms < Date.now() + 3 * 366 * DAY_MS) return { ok: true, value: sqlTime(ms) };
  }
  return { ok: false };
}

async function setNumber(env, memberId, until) {
  const n = newNumber();
  const salt = newToken().slice(0, 24);
  await env.DB.prepare(
    "UPDATE members SET pin_hash = ?2, pin_salt = ?3, pin_until = ?4, pin_off = 0, pin_misses = 0, pin_wait_until = 0, pin_locked = 0 WHERE id = ?1"
  )
    .bind(memberId, await pinHash(salt, n), salt, until)
    .run();
  return n;
}

// POST /v1/kids {name, teen?, until?}
async function addKid(env, me, request) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const b = await body(request);
  const name = cleanName(b.name);
  if (!name) return err(400, "name_needed", { message: "Type the kid's name." });
  const u = untilFrom(b.until);
  if (!u.ok) return err(400, "bad_until", { message: "Pick 1 day, 1 week, 30 days, 90 days, a future date, or no end date." });
  const dupe = await env.DB.prepare("SELECT 1 FROM members WHERE household_id = ?1 AND status = 'active' AND lower(name) = lower(?2)").bind(me.household.id, name).first();
  if (dupe) return err(409, "name_taken", { message: "Someone in this hub already has that name. Add a last initial so the names differ." });
  const mid = id("m");
  await env.DB.prepare("INSERT INTO members(id, household_id, name, role, is_owner, status, color, teen) VALUES (?1, ?2, ?3, 'kid', 0, 'active', ?4, ?5)")
    .bind(mid, me.household.id, name, String(b.color || "").replace(/[^0-9a-fA-F]/g, "").slice(0, 6) || (await nextColor(env, me.household.id)), b.teen ? 1 : 0)
    .run();
  const number = await setNumber(env, mid, u.value);
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1").bind(mid).first();
  return json({ ok: true, member: await memberAdminOut(env, m), number });
}

// POST /v1/members/:id/number {until?}: makes a new number; the old one stops working.
async function newKidNumber(env, me, memberId, request) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2 AND status = 'active' AND role = 'kid'").bind(memberId, me.household.id).first();
  if (!m) return err(404, "not_found");
  const b = await body(request);
  const u = b.until === undefined ? { ok: true, value: m.pin_until && parseSql(m.pin_until) > Date.now() ? m.pin_until : null } : untilFrom(b.until);
  if (!u.ok) return err(400, "bad_until", { message: "Pick 1 day, 1 week, 30 days, 90 days, a future date, or no end date." });
  const number = await setNumber(env, memberId, u.value);
  const out = await env.DB.prepare("SELECT * FROM members WHERE id = ?1").bind(memberId).first();
  return json({ ok: true, member: await memberAdminOut(env, out), number, send_to: m.teen && m.kid_email ? "kid" : "parent", kid_email: m.teen ? m.kid_email || null : null });
}

async function unlockKid(env, me, memberId) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const r = await env.DB.prepare("UPDATE members SET pin_misses = 0, pin_wait_until = 0, pin_locked = 0 WHERE id = ?1 AND household_id = ?2 AND role = 'kid' AND status = 'active'")
    .bind(memberId, me.household.id)
    .run();
  if (!r.meta || !r.meta.changes) {
    const m = await env.DB.prepare("SELECT 1 FROM members WHERE id = ?1 AND household_id = ?2 AND role = 'kid' AND status = 'active'").bind(memberId, me.household.id).first();
    if (!m) return err(404, "not_found");
  }
  return json({ ok: true });
}

// POST /v1/me/number-off: a kid who has an account sign-in turns their own number off.
async function kidNumberOff(env, me) {
  if (me.member.role !== "kid") return err(400, "kids_only");
  const w = await waysIn(env, me.member.id);
  if (w.accounts < 1) return err(400, "add_sign_in_first", { message: "Add a sign-in first, so you can still get in." });
  await env.DB.prepare("UPDATE members SET pin_off = 1 WHERE id = ?1").bind(me.member.id).run();
  return json({ ok: true });
}

async function hubByCode(env, raw, hosted) {
  const code = cleanHubCode(raw);
  if (!code) return null;
  const r = await env.DB.prepare("SELECT id FROM households WHERE hub_code = ?1").bind(code).first();
  return r ? loadHousehold(env, r.id, hosted) : null;
}

const numberLive = (m) => !!m.pin_hash && !m.pin_off && !(m.pin_until && parseSql(m.pin_until) <= Date.now());

// GET /v1/hubs/:hub_code/people: names for the hub link's sign-in screen. Only kids with a number in use.
async function hubPeople(env, request, raw, hosted) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "hubpeople:" + ip, 60, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  const hh = await hubByCode(env, raw, hosted);
  if (!hh) return err(404, "hub_not_found", { message: "That hub link didn't work. Ask a parent for it again." });
  const rows = (
    await env.DB.prepare("SELECT * FROM members WHERE household_id = ?1 AND status = 'active' AND role = 'kid' ORDER BY created_at").bind(hh.id).all()
  ).results.filter((m) => numberLive(m) && !removalDue(m));
  return json({ hub: { hub_code: hh.hub_code, name: hh.name, expired: hh.expired }, people: rows.map((m) => ({ id: m.id, name: m.name, color: m.color || "" })) });
}

// POST /v1/auth/number {hub_code, member_id, number, device_name}
async function numberSignIn(env, request, hosted) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "number:" + ip, 30, 600)) return err(429, "too_many", { message: "Too many tries. Wait a few minutes and try again." });
  const b = await body(request);
  const hh = await hubByCode(env, b.hub_code, hosted);
  const wrong = (extra = {}) => err(401, "number_wrong", { message: "That number didn't work. Try again.", ...extra });
  if (!hh) return err(404, "hub_not_found", { message: "That hub link didn't work. Ask a parent for it again." });
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2 AND status = 'active' AND role = 'kid'").bind(String(b.member_id || ""), hh.id).first();
  if (!m || removalDue(m)) return wrong();
  if (!m.pin_hash || m.pin_off) return err(403, "number_off", { message: "Your number is turned off. Sign in another way, or ask a parent." });
  if (m.pin_until && parseSql(m.pin_until) <= Date.now()) return err(403, "number_ended", { message: "Your number has ended. Ask a parent for a new one." });
  if (m.pin_locked) return err(423, "number_locked", { message: "Your number is locked after too many tries. Ask a parent to unlock it." });
  const now = Date.now();
  if (m.pin_wait_until > now) {
    const secs = Math.ceil((m.pin_wait_until - now) / 1000);
    return err(429, "wait", { retry_after: secs, message: `Wait ${secs} seconds and try again.` });
  }
  const n = String(b.number || "").replace(/\D/g, "");
  if (n.length === 6 && (await pinHash(m.pin_salt, n)) === m.pin_hash) {
    await env.DB.prepare("UPDATE members SET pin_misses = 0, pin_wait_until = 0 WHERE id = ?1").bind(m.id).run();
    if (hh.expired) return err(402, "hub_expired", { message: "This hub's time on the test server has run out. Ask a parent.", household: hh });
    const token = await startSession(env, m.id, request, { name: b.device_name });
    const fresh = await env.DB.prepare("SELECT * FROM members WHERE id = ?1").bind(m.id).first();
    return json({ ok: true, token, pending: false, linked: true, member: memberOut(fresh), household: hh });
  }
  const misses = (m.pin_misses || 0) + 1;
  if (misses >= PIN_LOCK_MISSES) {
    await env.DB.prepare("UPDATE members SET pin_misses = ?2, pin_locked = 1 WHERE id = ?1").bind(m.id, misses).run();
    await addAlert(env, hh.id, "number_locked", `${m.name}'s number locked after ${misses} wrong tries. A parent can unlock it in Family and sign-in.`, m.id);
    return err(423, "number_locked", { message: "Your number is locked after too many tries. Ask a parent to unlock it." });
  }
  const wait = misses >= PIN_SOFT_MISSES ? 30e3 * 2 ** (misses - PIN_SOFT_MISSES) : 0;
  await env.DB.prepare("UPDATE members SET pin_misses = ?2, pin_wait_until = ?3 WHERE id = ?1").bind(m.id, misses, wait ? now + wait : 0).run();
  return wrong(wait ? { retry_after: Math.ceil(wait / 1000), tries_left: PIN_LOCK_MISSES - misses } : { tries_left: PIN_LOCK_MISSES - misses });
}

// ----- devices -----

const sessionId = (hash) => hash.slice(0, 16);

async function listDevices(env, me) {
  const s = await adminState(env, me);
  const rows = (
    await env.DB.prepare(
      `SELECT s.token_hash, s.member_id, s.device, s.kind, s.name, s.created_at, s.last_seen, m.name AS member_name
         FROM sessions s JOIN members m ON m.id = s.member_id
        WHERE m.household_id = ?1 ${s.admin ? "" : "AND s.member_id = ?2"} ORDER BY s.last_seen DESC`
    )
      .bind(...(s.admin ? [me.household.id] : [me.household.id, me.member.id]))
      .all()
  ).results;
  return json({
    devices: rows.map((r) => ({
      id: sessionId(r.token_hash),
      member_id: r.member_id,
      member_name: r.member_name,
      name: r.name || r.device || "",
      kind: r.kind || "app",
      created_at: isoOut(r.created_at),
      last_seen: isoOut(r.last_seen),
      this_device: r.token_hash === me.tokenHash,
    })),
  });
}

async function removeDevice(env, me, sid) {
  if (!/^[0-9a-f]{16}$/.test(sid)) return err(404, "not_found");
  const row = await env.DB.prepare(
    "SELECT s.token_hash, s.member_id FROM sessions s JOIN members m ON m.id = s.member_id WHERE m.household_id = ?1 AND substr(s.token_hash, 1, 16) = ?2"
  )
    .bind(me.household.id, sid)
    .first();
  if (!row) return err(404, "not_found");
  if (row.member_id !== me.member.id) {
    const no = await needAdmin(env, me);
    if (no) return no;
  }
  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1").bind(row.token_hash).run();
  return json({ ok: true });
}

// POST /v1/tv/code {tv_name}: on a phone or iPad, a one-use code the TV signs in with (as this person).
async function tvCode(env, me, request) {
  if (me.kind === "tv") return err(403, "not_on_tv", { message: "Sign in a TV from a phone or iPad." });
  if (await limited(env, "tvcode:" + me.member.id, 20, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  const b = await body(request);
  const tvName = cleanName(b.tv_name) || "TV";
  const c = await oneUseCode(env, me.household.id, { role: me.member.role, name: tvName, by: me.member.id, memberId: me.member.id, purpose: "tv", ms: TV_CODE_MINUTES * 60e3 });
  if (!c) return err(500, "try_again");
  return json({ ok: true, code: c.code, tv_name: tvName, expires_at: c.expires_at });
}

// POST /v1/join with an 8-letter code: a parent invite, a TV sign-in or a restore code.
async function joinV3(env, request, hosted, code, b) {
  const c = await env.DB.prepare("SELECT * FROM join_codes WHERE code = ?1 AND uses_left > 0 AND expires_at > datetime('now') AND purpose IS NOT NULL").bind(code).first();
  const notFound = () => err(404, "code_not_found", { message: "That code didn't work. Ask a parent for a new one." });
  if (!c) return notFound();
  const hh = await loadHousehold(env, c.household_id, hosted);
  if (!hh) return notFound();
  if (hh.expired) return err(402, "hub_expired", { message: "This hub's time on the test server has run out. Ask the parent who set it up.", household: hh });
  const use = async () => {
    const r = await env.DB.prepare("UPDATE join_codes SET uses_left = uses_left - 1 WHERE code = ?1 AND uses_left > 0").bind(code).run();
    return !!(r.meta && r.meta.changes);
  };

  if (c.purpose === "tv" || c.purpose === "restore") {
    const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2 AND status = 'active'").bind(c.member_id, c.household_id).first();
    if (!m || removalDue(m)) return notFound();
    if (!(await use())) return notFound();
    const isTv = c.purpose === "tv";
    const token = await startSession(env, m.id, request, { kind: isTv ? "tv" : "app", name: isTv ? c.name : b.device_name });
    if (!isTv) await addAlert(env, hh.id, "restored", `${m.name} signed back in with a code from a parent.`, m.id);
    return json({ ok: true, token, pending: false, linked: true, tv: isTv, member: memberOut(m), household: hh });
  }

  if (c.purpose === "invite") {
    const name = cleanName(c.name) || cleanName(b.name);
    if (!name) return err(400, "your_name_needed", { message: "Tell us your name." });
    let acct = null;
    if (b.account_ticket) {
      acct = await takeAccount(env, b.account_ticket);
      if (!acct) return err(401, "ticket_expired", { message: "That sign-in took too long. Sign in again, then type the code." });
      if (hh.allowed_methods && !hh.allowed_methods.includes(METHOD_OF[acct.provider])) acct = null;
    }
    if (!(await use())) return notFound();
    const mid = id("m");
    await env.DB.prepare("INSERT INTO members(id, household_id, name, role, is_owner, status, color) VALUES (?1, ?2, ?3, 'parent', 0, 'active', ?4)")
      .bind(mid, c.household_id, name, await nextColor(env, c.household_id))
      .run();
    let linked = false;
    if (acct) linked = await linkAccount(env, mid, c.household_id, acct);
    const by = c.created_by ? await env.DB.prepare("SELECT name FROM members WHERE id = ?1").bind(c.created_by).first() : null;
    await addAlert(env, hh.id, "invite_used", `${name} joined as a parent${by ? " with " + by.name + "'s invite" : ""}.`, mid);
    const token = await startSession(env, mid, request, { name: b.device_name });
    const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1").bind(mid).first();
    return json({ ok: true, token, pending: false, account_linked: linked, member: memberOut(m), household: hh });
  }
  return notFound();
}

// ----- the directory -----

async function directoryLookup(env, request, raw) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "dir:" + ip, 120, 3600)) return err(429, "too_many");
  const code = cleanHubCode(raw);
  if (!code) return err(404, "hub_not_found");
  const r = await env.DB.prepare("SELECT hub_code, storage, server FROM hub_registry WHERE hub_code = ?1").bind(code).first();
  if (!r) return err(404, "hub_not_found", { message: "That hub link didn't work. Ask a parent for it again." });
  const storage = r.storage || "test";
  return json({ hub_code: r.hub_code, storage, server: storage === "test" ? "https://api.oikosly.com" : storage === "own" ? r.server || null : null });
}

// What a parent with admin sees about each person.
async function memberAdminOut(env, m) {
  const out = memberOut(m);
  out.removing_at = m.remove_at ? isoOut(m.remove_at) : null;
  if (m.role === "kid") {
    out.number = { set: !!m.pin_hash, on: numberLive(m), off: !!m.pin_off, until: m.pin_until ? isoOut(m.pin_until) : null, locked: !!m.pin_locked, misses: m.pin_misses || 0 };
    out.teen = !!m.teen;
    out.may_link = !!m.may_link;
    out.kid_email = m.teen ? m.kid_email || null : null;
  }
  const w = await waysIn(env, m.id);
  out.sign_ins = w.accounts;
  out.has_recovery = w.recovery;
  if (m.role === "parent") out.admin = w.accounts >= 1 && w.total >= 2;
  return out;
}

// ---------- setup routes ----------

async function config(env, hosted) {
  const out = { ok: true, service: "oikosly", mode: hosted ? "test" : OWN_KIND, methods: availableMethods(env), version: 3, account_first: true };
  if (hosted) {
    out.needs = "server_code";
  } else {
    // In iCloud the hub is the family's own iCloud: nothing extra is needed to make it.
    out.needs = inICloud(env) ? "nothing" : "setup_key";
    out.has_hub = (await householdCount(env)) > 0;
    out.ready = inICloud(env) || !!env.SETUP_KEY;
  }
  return json(out);
}

async function createHousehold(env, request, hosted) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "create:" + ip, 10, 3600)) return err(429, "too_many", { message: "Too many tries from here. Try again in an hour." });
  const b = await body(request);
  const hhName = cleanName(b.household_name);
  const you = cleanName(b.your_name);
  if (!hhName) return err(400, "household_name_needed", { message: "Give your family hub a name." });
  if (!you) return err(400, "your_name_needed", { message: "Tell us your name." });

  // Account first: the person creating the hub has signed in (an account ticket), or is signed in to another hub
  // here with an account sign-in, which is copied to the new hub.
  let accounts = [];
  if (b.account_ticket) {
    const a = await takeAccount(env, b.account_ticket);
    if (!a) return err(401, "ticket_expired", { message: "That sign-in took too long. Sign in again, then create the hub." });
    accounts = [a];
  } else {
    const me = await whoami(env, request, hosted);
    if (me && me.member.status === "active" && me.kind !== "tv") {
      accounts = (
        await env.DB.prepare("SELECT provider, subject, email FROM identities WHERE member_id = ?1 AND provider IN ('apple','google','passkey','cloudflare_access','microsoft')")
          .bind(me.member.id)
          .all()
      ).results;
    }
  }
  if (!accounts.length) return err(401, "sign_in_first", { message: "Sign in with Apple, Google or email first, then create your hub." });

  let sc = null;
  if (hosted) {
    if (!cleanCode(b.server_code)) return err(403, "server_code_needed", { message: "The test server needs a code from Oikosly." });
    sc = await findServerCode(env, b.server_code);
    if (!sc) return err(403, "server_code_not_found", { message: "That test server code didn't work. Check it, or ask for a new one." });
  } else {
    if (!inICloud(env)) {
      if (!env.SETUP_KEY) return err(503, "setup_key_missing", { message: "This server isn't finished. Run the Oikosly setup again." });
      if (!(await sameSecret(b.setup_key, env.SETUP_KEY))) return err(403, "setup_key_wrong", { message: "That setup key doesn't match this server." });
    }
    if ((await householdCount(env)) > 0) return err(409, "hub_exists", { message: inICloud(env) ? "Your iCloud already has an Oikosly hub. Join it with a code from a parent." : "This server already has a hub. Join it with a code from a parent." });
  }

  const tz = String(b.tz || "").slice(0, 60);
  const hid = id("hh");
  const mid = id("m");
  const expires = sc ? sqlTime(Date.now() + sc.days * DAY_MS) : null;
  const methods = ["code", "apple", "google", "passkey"];
  if (accessConf(env) && !inICloud(env)) methods.push("cloudflare_access");
  const stmts = [
    env.DB.prepare("INSERT INTO households(id, hub_code, name, tz, allowed_methods, expires_at) VALUES (?1, ?5, ?2, ?3, ?6, ?4)").bind(hid, hhName, tz, expires, newHubCode(), JSON.stringify(methods)),
    env.DB.prepare("INSERT INTO members(id, household_id, name, role, is_owner, status, color) VALUES (?1, ?2, ?3, 'parent', 1, 'active', ?4)").bind(mid, hid, you, COLORS[0]),
  ];
  if (sc) stmts.push(...useCodeStmts(env, sc, hid, "start"));
  await env.DB.batch(stmts);
  for (const a of accounts) await linkAccount(env, mid, hid, a);
  const token = await startSession(env, mid, request, { name: b.device_name });
  const recoveryCode = await newRecoveryCode(env, mid);
  if (hosted) await registerHere(env, hid, "test");
  else await reportHub(env, hid, new URL(request.url).origin);
  return json({
    ok: true,
    token,
    recovery_code: recoveryCode,
    member: { id: mid, name: you, role: "parent", is_owner: true, status: "active", color: COLORS[0] },
    household: await loadHousehold(env, hid, hosted),
  });
}

async function renew(env, me, request, hosted) {
  if (!hosted) return err(400, "not_needed", { message: "Hubs on your own server don't expire." });
  if (me.member.role !== "parent") return err(403, "parents_only", { message: "Ask a parent to add the code." });
  if (await limited(env, "renew:" + me.household.id, 10, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
  const b = await body(request);
  const sc = await findServerCode(env, b.code || b.server_code);
  if (!sc) return err(404, "server_code_not_found", { message: "That code didn't work. Check it, or ask for a new one." });
  const cur = await env.DB.prepare("SELECT expires_at FROM households WHERE id = ?1").bind(me.household.id).first();
  const base = Math.max(Date.now(), parseSql(cur?.expires_at) || 0);
  const next = sqlTime(base + sc.days * DAY_MS);
  await env.DB.batch([
    env.DB.prepare("UPDATE households SET expires_at = ?2, expired_notice = NULL WHERE id = ?1").bind(me.household.id, next),
    ...useCodeStmts(env, sc, me.household.id, "renew"),
  ]);
  return json({ ok: true, added_days: sc.days, household: await loadHousehold(env, me.household.id, hosted) });
}

async function updateHousehold(env, me, request, hosted) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const b = await body(request);
  const sets = [];
  const vals = [];
  if (b.name !== undefined) {
    const n = cleanName(b.name);
    if (!n) return err(400, "name_needed");
    sets.push("name = ?" + (vals.length + 1));
    vals.push(n);
  }
  if (b.tz !== undefined) {
    sets.push("tz = ?" + (vals.length + 1));
    vals.push(String(b.tz).slice(0, 60));
  }
  if (b.allowed_methods !== undefined) {
    const ok = ["code", "google", "microsoft", "apple", "passkey", "email", "cloudflare_access"];
    // Email sign-in (Cloudflare Access) isn't offered on iCloud hubs.
    const list = [...new Set((Array.isArray(b.allowed_methods) ? b.allowed_methods : []).filter((x) => ok.includes(x) && !(inICloud(env) && (x === "email" || x === "cloudflare_access"))))];
    if (!list.includes("code")) list.unshift("code"); // join codes always work, so kids can get in
    sets.push("allowed_methods = ?" + (vals.length + 1));
    vals.push(JSON.stringify(list));
  }
  if (!sets.length) return err(400, "nothing_to_change");
  vals.push(me.household.id);
  await env.DB.prepare(`UPDATE households SET ${sets.join(", ")} WHERE id = ?${vals.length}`).bind(...vals).run();
  return json({ ok: true, household: await loadHousehold(env, me.household.id, hosted) });
}

async function listMembers(env, me) {
  await finishDueRemovals(env, me.household.id);
  const admin = (await adminState(env, me)).admin;
  const parent = me.member.role === "parent";
  const rows = await env.DB.prepare(
    `SELECT * FROM members
      WHERE household_id = ?1 AND status IN (${parent ? "'active','pending'" : "'active'"}) ORDER BY is_owner DESC, created_at`
  )
    .bind(me.household.id)
    .all();
  if (!admin) return json({ admin: false, members: rows.results.map(memberOut) });
  const out = [];
  for (const m of rows.results) out.push(await memberAdminOut(env, m));
  return json({ admin: true, members: out });
}

async function updateMember(env, me, memberId, request) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2").bind(memberId, me.household.id).first();
  if (!m || m.status === "removed") return err(404, "not_found");
  const b = await body(request);
  const sets = [];
  const vals = [];
  if (b.name !== undefined) {
    const n = cleanName(b.name);
    if (!n) return err(400, "name_needed");
    sets.push("name = ?" + (vals.length + 1));
    vals.push(n);
  }
  if (b.role !== undefined) {
    if (!["parent", "kid"].includes(b.role)) return err(400, "bad_role");
    if (m.role === "parent" && b.role === "kid" && (await activeParents(env, me.household.id, m.id)) < 1) return err(400, "last_parent", { message: "A hub needs at least one parent." });
    sets.push("role = ?" + (vals.length + 1));
    vals.push(b.role);
  }
  if (b.color !== undefined) {
    const c = String(b.color).replace(/[^0-9a-fA-F]/g, "").slice(0, 6);
    sets.push("color = ?" + (vals.length + 1));
    vals.push(c);
  }
  // Kids: 13 and up, may add a sign-in, their email (13 and up only), their number's end date or turning it off.
  const kid = (b.role || m.role) === "kid";
  const flag = (k, col) => {
    if (b[k] === undefined) return;
    sets.push(col + " = ?" + (vals.length + 1));
    vals.push(b[k] ? 1 : 0);
  };
  if (kid) {
    flag("teen", "teen");
    flag("may_link", "may_link");
    flag("number_off", "pin_off");
    if (b.kid_email !== undefined) {
      const e = String(b.kid_email || "").trim().toLowerCase().slice(0, 200);
      if (e && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) return err(400, "bad_email", { message: "That email doesn't look right." });
      const teen = b.teen !== undefined ? !!b.teen : !!m.teen;
      if (e && !teen) return err(400, "teens_only", { message: "A kid's email can be added from age 13." });
      sets.push("kid_email = ?" + (vals.length + 1));
      vals.push(e || null);
    }
    if (b.teen === false || b.teen === 0) sets.push("kid_email = NULL");
    if (b.until !== undefined) {
      const u = untilFrom(b.until);
      if (!u.ok) return err(400, "bad_until", { message: "Pick 1 day, 1 week, 30 days, 90 days, a future date, or no end date." });
      sets.push("pin_until = ?" + (vals.length + 1));
      vals.push(u.value);
    }
  }
  if (!sets.length) return err(400, "nothing_to_change");
  vals.push(memberId);
  await env.DB.prepare(`UPDATE members SET ${sets.join(", ")} WHERE id = ?${vals.length}`).bind(...vals).run();
  const out = await env.DB.prepare("SELECT * FROM members WHERE id = ?1").bind(memberId).first();
  return json({ ok: true, member: await memberAdminOut(env, out) });
}

// Kids (and people still waiting to be let in) are removed right away. A parent is removed after 3 days, every
// parent is alerted, and any other parent can undo it in that time. The last parent can't be removed.
async function removeMember(env, me, memberId) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2").bind(memberId, me.household.id).first();
  if (!m || m.status === "removed") return err(404, "not_found");
  if (m.role === "parent" && m.status === "active") {
    if (m.remove_at) return json({ ok: true, removing_at: isoOut(m.remove_at) });
    if ((await activeParents(env, me.household.id, m.id)) < 1) return err(400, "last_parent", { message: "A hub needs at least one parent." });
    const at = sqlTime(Date.now() + PARENT_REMOVE_DAYS * DAY_MS);
    await env.DB.prepare("UPDATE members SET remove_at = ?2, remove_by = ?3 WHERE id = ?1").bind(memberId, at, me.member.id).run();
    const who = m.id === me.member.id ? `${me.member.name} chose to leave` : `${me.member.name} started removing ${m.name}`;
    await addAlert(env, me.household.id, "parent_removing", `${who}. It takes effect in ${PARENT_REMOVE_DAYS} days, and any other parent can undo it before then.`, m.id);
    return json({ ok: true, removing_at: isoOut(at) });
  }
  await env.DB.prepare("UPDATE join_requests SET status = 'denied', decided_by = ?2, decided_at = datetime('now') WHERE member_id = ?1 AND status = 'pending'").bind(memberId, me.member.id).run();
  await finishRemoval(env, memberId);
  return json({ ok: true });
}

async function createCode(env, me, request) {
  const b = await body(request);
  // link_self: a code that signs another device of yours in as you (the same person, not a new member).
  // Anyone on a phone or iPad can make one for themselves; codes that add people need admin.
  const linkSelf = !!b.link_self;
  if (linkSelf) {
    const tv = notOnTv(me);
    if (tv) return tv;
  } else {
    const no = await needAdmin(env, me);
    if (no) return no;
  }
  if (await limited(env, "codes:" + me.household.id, 30, 3600)) return err(429, "too_many");
  const role = linkSelf ? me.member.role : b.role === "parent" ? "parent" : "kid";
  const name = cleanName(b.name);
  const uses = Math.max(1, Math.min(10, parseInt(b.uses, 10) || 1));
  const hours = Math.max(1, Math.min(168, parseInt(b.hours, 10) || 48));
  const needsApproval = b.needs_approval && !linkSelf ? 1 : 0;
  const expires = sqlTime(Date.now() + hours * 3600 * 1000);
  for (let i = 0; i < 5; i++) {
    const code = newCode();
    try {
      await env.DB.prepare(
        "INSERT INTO join_codes(code, household_id, role, name, needs_approval, uses_left, created_by, expires_at, member_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
      )
        .bind(code, me.household.id, role, name || null, needsApproval, uses, me.member.id, expires, linkSelf ? me.member.id : null)
        .run();
      return json({ ok: true, code, role, name, uses_left: uses, needs_approval: !!needsApproval, link_self: linkSelf, expires_at: expires + "Z" });
    } catch (e) {
      // collision: try another code
    }
  }
  return err(500, "try_again");
}

async function listCodes(env, me) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const rows = await env.DB.prepare(
    "SELECT code, role, name, needs_approval, uses_left, expires_at, member_id, purpose FROM join_codes WHERE household_id = ?1 AND uses_left > 0 AND expires_at > datetime('now') AND (purpose IS NULL OR purpose = 'invite') ORDER BY created_at DESC"
  )
    .bind(me.household.id)
    .all();
  return json({
    codes: rows.results.map((r) => ({
      code: r.code,
      role: r.role,
      name: r.name,
      uses_left: r.uses_left,
      needs_approval: !!r.needs_approval,
      link_self: !!r.member_id,
      invite: r.purpose === "invite",
      expires_at: r.expires_at + "Z",
    })),
  });
}

async function deleteCode(env, me, code) {
  const no = await needAdmin(env, me);
  if (no) return no;
  await env.DB.prepare("DELETE FROM join_codes WHERE code = ?1 AND household_id = ?2").bind(cleanCode(code), me.household.id).run();
  return json({ ok: true });
}

async function join(env, request, hosted) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "join:" + ip, 10, 600)) return err(429, "too_many", { message: "Too many tries. Wait a few minutes and try again." });
  const b = await body(request);
  const code = cleanCode(b.code);
  if (code.length === 16) return recover(env, request, code, hosted);
  if (code.length === 8) return joinV3(env, request, hosted, code, b);
  if (code.length !== 6) return err(400, "bad_code", { message: "An invite code is 8 letters and numbers. A recovery code is 16." });
  const c = await env.DB.prepare("SELECT * FROM join_codes WHERE code = ?1 AND uses_left > 0 AND expires_at > datetime('now')").bind(code).first();
  if (!c) return err(404, "code_not_found", { message: "That code didn't work. Ask a parent for a new one." });
  const hh = await loadHousehold(env, c.household_id, hosted);
  if (!hh) return err(404, "code_not_found", { message: "That code didn't work. Ask a parent for a new one." });
  if (hh.expired) return err(402, "hub_expired", { message: "This hub's time on the test server has run out. Ask the parent who set it up.", household: hh });

  // A link code signs this device in as the person who made it. No new person is added.
  if (c.member_id) {
    const lm = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2 AND status = 'active'").bind(c.member_id, c.household_id).first();
    if (!lm) return err(404, "code_not_found", { message: "That code didn't work. Ask a parent for a new one." });
    await env.DB.prepare("UPDATE join_codes SET uses_left = uses_left - 1 WHERE code = ?1").bind(code).run();
    const ltoken = await startSession(env, lm.id, request, { name: b.device_name });
    return json({ ok: true, token: ltoken, pending: false, linked: true, member: memberOut(lm), household: hh });
  }
  const name = cleanName(b.name) || cleanName(c.name);
  if (!name) return err(400, "your_name_needed", { message: "Tell us your name." });

  const mid = id("m");
  const color = await nextColor(env, c.household_id);
  const status = c.needs_approval ? "pending" : "active";
  const stmts = [
    env.DB.prepare("UPDATE join_codes SET uses_left = uses_left - 1 WHERE code = ?1").bind(code),
    env.DB.prepare("INSERT INTO members(id, household_id, name, role, is_owner, status, color) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)").bind(
      mid,
      c.household_id,
      name,
      c.role,
      status,
      color
    ),
  ];
  if (status === "pending") {
    stmts.push(env.DB.prepare("INSERT INTO join_requests(id, household_id, member_id, method) VALUES (?1, ?2, ?3, 'code')").bind(id("rq"), c.household_id, mid));
  }
  await env.DB.batch(stmts);
  const token = await startSession(env, mid, request, { name: b.device_name });
  return json({
    ok: true,
    token,
    pending: status === "pending",
    member: { id: mid, name, role: c.role, is_owner: false, status, color },
    household: hh,
  });
}

async function listRequests(env, me) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const rows = await env.DB.prepare(
    `SELECT r.id, r.method, r.email, r.created_at, m.id AS member_id, m.name, m.role
       FROM join_requests r JOIN members m ON m.id = r.member_id
      WHERE r.household_id = ?1 AND r.status = 'pending' ORDER BY r.created_at`
  )
    .bind(me.household.id)
    .all();
  return json({ requests: rows.results });
}

async function decide(env, me, reqId, request) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const r = await env.DB.prepare("SELECT * FROM join_requests WHERE id = ?1 AND household_id = ?2 AND status = 'pending'").bind(reqId, me.household.id).first();
  if (!r) return err(404, "not_found");
  const b = await body(request);
  if (b.decision === "approve") {
    const role = b.role === "parent" ? "parent" : b.role === "kid" ? "kid" : null;
    await env.DB.batch([
      env.DB.prepare("UPDATE join_requests SET status = 'approved', decided_by = ?2, decided_at = datetime('now') WHERE id = ?1").bind(reqId, me.member.id),
      role
        ? env.DB.prepare("UPDATE members SET status = 'active', role = ?2 WHERE id = ?1").bind(r.member_id, role)
        : env.DB.prepare("UPDATE members SET status = 'active' WHERE id = ?1").bind(r.member_id),
    ]);
    return json({ ok: true, approved: true });
  }
  if (b.decision === "deny") {
    await env.DB.batch([
      env.DB.prepare("UPDATE join_requests SET status = 'denied', decided_by = ?2, decided_at = datetime('now') WHERE id = ?1").bind(reqId, me.member.id),
      env.DB.prepare("UPDATE members SET status = 'removed' WHERE id = ?1").bind(r.member_id),
      env.DB.prepare("DELETE FROM sessions WHERE member_id = ?1").bind(r.member_id),
    ]);
    return json({ ok: true, denied: true });
  }
  return err(400, "decision_needed");
}


// ---------- Calendar links (iCal / webcal subscriptions) ----------
// A parent pastes a calendar's iCal link (Google "Secret address in iCal format", iCloud public calendar,
// Outlook "Publish calendar" ICS link, a school or team calendar). The server reads it about once an hour,
// while someone is looking at the hub, and keeps a copy of the events from two weeks ago to six months ahead.
// They show in every app like other events, read only, in the color of the person they belong to.
// The link itself is shown only to parents, because a calendar's secret link lets anyone read it.

const FEED_MAX = 10;
const FEED_REFRESH_MS = 60 * 60e3;
const FEED_MAX_BYTES = 3 * 1024 * 1024;
const FEED_PAST_DAYS = 14;
const FEED_AHEAD_DAYS = 190;
const FEED_MAX_ROWS = 1500;

let feedsReady = false;
async function ensureFeeds(env) {
  if (feedsReady) return;
  await env.DB.batch([
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS calendar_feeds (
         id TEXT PRIMARY KEY, household_id TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, who TEXT NOT NULL DEFAULT '[]',
         created_by TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')),
         fetched_at INTEGER NOT NULL DEFAULT 0, ok_at INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT '',
         event_count INTEGER NOT NULL DEFAULT 0)`
    ),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS calendar_feeds_hh ON calendar_feeds(household_id)"),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS feed_events (
         id TEXT PRIMARY KEY, feed_id TEXT NOT NULL, household_id TEXT NOT NULL, title TEXT NOT NULL,
         start_utc TEXT NOT NULL, end_utc TEXT, all_day INTEGER NOT NULL DEFAULT 0, location TEXT NOT NULL DEFAULT '',
         notes TEXT NOT NULL DEFAULT '', is_private INTEGER NOT NULL DEFAULT 0)`
    ),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS feed_events_hh ON feed_events(household_id, start_utc)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS feed_events_feed ON feed_events(feed_id)"),
  ]);
  feedsReady = true;
}

function cleanFeedUrl(raw) {
  let s = String(raw || "").trim();
  s = s.replace(/^webcals?:\/\//i, "https://");
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (u.username || u.password) return null;
  const h = u.hostname.toLowerCase();
  if (!h.includes(".") || h.startsWith("[") || /^[\d.]+$/.test(h)) return null;
  if (/(^|\.)(localhost|local|internal|lan|home|arpa)$/.test(h)) return null;
  const out = u.toString();
  return out.length <= 2000 ? out : null;
}

const FEED_MESSAGES = {
  private: "That calendar is private. Use its secret or public link in iCal format.",
  not_found: "That calendar link doesn't work anymore. Copy a fresh one from the calendar.",
  not_calendar: "That link isn't a calendar. Look for a link in iCal format, often ending in .ics or starting with webcal://.",
  too_big: "That calendar is too big to show (over 3 MB).",
  unreachable: "Couldn't reach that calendar. Oikosly tries again within the hour.",
};
const feedMessage = (s) => (s ? FEED_MESSAGES[s] || FEED_MESSAGES.unreachable : "");

async function fetchFeedText(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(url, {
      headers: { "user-agent": "Oikosly-Calendar/1.0 (+https://oikosly.com)", accept: "text/calendar, text/plain;q=0.9, */*;q=0.5" },
      redirect: "follow",
      signal: ctl.signal,
    });
    if (r.status === 401 || r.status === 403) return { error: "private" };
    if (r.status === 404 || r.status === 410) return { error: "not_found" };
    if (!r.ok || !r.body) return { error: "unreachable" };
    const reader = r.body.getReader();
    const chunks = [];
    let n = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      n += value.length;
      if (n > FEED_MAX_BYTES) {
        ctl.abort();
        return { error: "too_big" };
      }
      chunks.push(value);
    }
    const buf = new Uint8Array(n);
    let o = 0;
    for (const c of chunks) {
      buf.set(c, o);
      o += c.length;
    }
    const text = new TextDecoder().decode(buf);
    if (!/BEGIN:VCALENDAR/i.test(text.slice(0, 4000))) return { error: "not_calendar" };
    return { text };
  } catch (e) {
    return { error: "unreachable" };
  } finally {
    clearTimeout(timer);
  }
}

// --- iCal reading ---

function icsLines(text) {
  const out = [];
  for (const l of text.replace(/\r\n|\r/g, "\n").split("\n")) {
    if ((l.startsWith(" ") || l.startsWith("\t")) && out.length) out[out.length - 1] += l.slice(1);
    else if (l.trim()) out.push(l);
  }
  return out;
}

function icsProp(line) {
  let i = 0;
  let q = false;
  for (; i < line.length; i++) {
    const c = line[i];
    if (c === '"') q = !q;
    else if (c === ":" && !q) break;
  }
  const parts = line.slice(0, i).split(";");
  const params = {};
  for (const p of parts.slice(1)) {
    const k = p.indexOf("=");
    if (k > 0) params[p.slice(0, k).toUpperCase()] = p.slice(k + 1).replace(/^"|"$/g, "");
  }
  return { name: parts[0].toUpperCase(), params, value: line.slice(i + 1) };
}

const icsText = (v) => String(v || "").replace(/\\n/gi, "\n").replace(/\\([,;\\])/g, "$1").trim();

function icsEvents(text) {
  const evs = [];
  let cur = null;
  let depth = 0;
  let calTz = "";
  for (const line of icsLines(text)) {
    const p = icsProp(line);
    if (p.name === "BEGIN") {
      if (cur) depth++;
      else if (p.value.trim().toUpperCase() === "VEVENT") {
        cur = { exdates: [], rdates: [] };
        depth = 0;
      }
      continue;
    }
    if (p.name === "END") {
      if (cur) {
        if (depth > 0) depth--;
        else if (p.value.trim().toUpperCase() === "VEVENT") {
          evs.push(cur);
          cur = null;
        }
      }
      continue;
    }
    if (!cur) {
      if (p.name === "X-WR-TIMEZONE") calTz = p.value.trim();
      continue;
    }
    if (depth > 0) continue; // alarms inside the event
    if (p.name === "UID") cur.uid = p.value.trim();
    else if (p.name === "SUMMARY") cur.title = icsText(p.value);
    else if (p.name === "LOCATION") cur.location = icsText(p.value);
    else if (p.name === "DESCRIPTION") cur.notes = icsText(p.value);
    else if (p.name === "DTSTART") cur.start = p;
    else if (p.name === "DTEND") cur.end = p;
    else if (p.name === "DURATION") cur.duration = p.value.trim();
    else if (p.name === "RRULE") cur.rrule = p.value.trim();
    else if (p.name === "EXDATE") cur.exdates.push(p);
    else if (p.name === "RDATE") cur.rdates.push(p);
    else if (p.name === "RECURRENCE-ID") cur.recurrenceId = p;
    else if (p.name === "STATUS") cur.status = p.value.trim().toUpperCase();
    else if (p.name === "CLASS") cur.cls = p.value.trim().toUpperCase();
  }
  return { evs, calTz };
}

// Windows time zone names that Outlook and Exchange put in calendars.
const WIN_TZ = {
  "Eastern Standard Time": "America/New_York", "US Eastern Standard Time": "America/Indiana/Indianapolis",
  "Central Standard Time": "America/Chicago", "Mountain Standard Time": "America/Denver",
  "US Mountain Standard Time": "America/Phoenix", "Pacific Standard Time": "America/Los_Angeles",
  "Alaskan Standard Time": "America/Anchorage", "Hawaiian Standard Time": "Pacific/Honolulu",
  "Atlantic Standard Time": "America/Halifax", "Newfoundland Standard Time": "America/St_Johns",
  "Canada Central Standard Time": "America/Regina", "Central America Standard Time": "America/Guatemala",
  "Mexico Standard Time": "America/Mexico_City", "Central Standard Time (Mexico)": "America/Mexico_City",
  "SA Pacific Standard Time": "America/Bogota", "E. South America Standard Time": "America/Sao_Paulo",
  "GMT Standard Time": "Europe/London", "Greenwich Standard Time": "Atlantic/Reykjavik",
  "W. Europe Standard Time": "Europe/Berlin", "Romance Standard Time": "Europe/Paris",
  "Central Europe Standard Time": "Europe/Budapest", "Central European Standard Time": "Europe/Warsaw",
  "E. Europe Standard Time": "Europe/Chisinau", "FLE Standard Time": "Europe/Kiev", "GTB Standard Time": "Europe/Bucharest",
  "South Africa Standard Time": "Africa/Johannesburg", "Israel Standard Time": "Asia/Jerusalem",
  "Arabian Standard Time": "Asia/Dubai", "India Standard Time": "Asia/Kolkata", "China Standard Time": "Asia/Shanghai",
  "Singapore Standard Time": "Asia/Singapore", "Tokyo Standard Time": "Asia/Tokyo", "Korea Standard Time": "Asia/Seoul",
  "AUS Eastern Standard Time": "Australia/Sydney", "E. Australia Standard Time": "Australia/Brisbane",
  "W. Australia Standard Time": "Australia/Perth", "New Zealand Standard Time": "Pacific/Auckland",
  UTC: "UTC", "Coordinated Universal Time": "UTC",
};

function zoneOk(z) {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: z });
    return true;
  } catch {
    return false;
  }
}

function pickZone(tzid, fallback) {
  if (!tzid) return fallback;
  let z = String(tzid).trim();
  if (WIN_TZ[z]) z = WIN_TZ[z];
  if (zoneOk(z)) return z;
  const m = z.match(/([A-Za-z]+\/[A-Za-z_+-]+(?:\/[A-Za-z_+-]+)?)$/);
  if (m && zoneOk(m[1])) return m[1];
  return fallback;
}

const zoneFmts = new Map();
function zoneOffsetMs(zone, utcMs) {
  if (zone === "UTC") return 0;
  let f = zoneFmts.get(zone);
  if (!f) {
    f = new Intl.DateTimeFormat("en-US", {
      timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
    });
    zoneFmts.set(zone, f);
  }
  const t = Math.floor(utcMs / 1000) * 1000;
  const p = {};
  for (const x of f.formatToParts(new Date(t))) p[x.type] = x.value;
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second) - t;
}

// Wall-clock times are kept as "naive" milliseconds (the clock reading treated as if it were UTC), so repeats
// step through days without daylight saving getting in the way. naiveToUtc turns one into a real moment.
function naiveToUtc(naive, zone) {
  if (zone === "UTC") return naive;
  const off = zoneOffsetMs(zone, naive);
  let t = naive - off;
  const off2 = zoneOffsetMs(zone, t);
  if (off2 !== off) t = naive - off2;
  return t;
}
const utcToNaive = (utc, zone) => utc + zoneOffsetMs(zone, utc);

function icsTime(p, zone) {
  if (!p) return null;
  const v = p.value.trim();
  let m = v.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (m || String(p.params.VALUE || "").toUpperCase() === "DATE") {
    m = m || v.match(/^(\d{4})(\d{2})(\d{2})/);
    if (!m) return null;
    return { allDay: true, naive: Date.UTC(+m[1], +m[2] - 1, +m[3]), zone };
  }
  m = v.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})?(Z)?$/i);
  if (!m) return null;
  return {
    allDay: false,
    naive: Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)),
    zone: m[7] ? "UTC" : pickZone(p.params.TZID, zone),
  };
}

// The moments listed in an EXDATE, RDATE or RECURRENCE-ID line, as naive times in `zone`.
function icsTimeList(p, zone) {
  const out = [];
  for (const v of p.value.split(",")) {
    const t = icsTime({ params: p.params, value: v }, zone);
    if (t) out.push(t.allDay ? t.naive : utcToNaive(naiveToUtc(t.naive, t.zone), zone));
  }
  return out;
}

function icsDuration(s) {
  const m = String(s || "").match(/^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/i);
  if (!m) return null;
  const secs = (+m[2] || 0) * 604800 + (+m[3] || 0) * 86400 + (+m[4] || 0) * 3600 + (+m[5] || 0) * 60 + (+m[6] || 0);
  return (m[1] === "-" ? -1 : 1) * secs * 1000;
}

const WEEKDAYS = { SU: 0, MO: 1, TU: 2, WE: 3, TH: 4, FR: 5, SA: 6 };

// Days of one month that match BYDAY / BYMONTHDAY (or the start's day of the month).
function monthDays(y, mo, r, startDay) {
  const dim = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate();
  let days = [];
  if (r.bymonthday) {
    for (const d of r.bymonthday) {
      const x = d > 0 ? d : dim + d + 1;
      if (x >= 1 && x <= dim) days.push(x);
    }
  } else if (r.byday) {
    for (const b of r.byday) {
      const all = [];
      for (let d = 1; d <= dim; d++) if (new Date(Date.UTC(y, mo, d)).getUTCDay() === b.wd) all.push(d);
      if (!b.n) days.push(...all);
      else {
        const x = b.n > 0 ? all[b.n - 1] : all[all.length + b.n];
        if (x) days.push(x);
      }
    }
  } else if (startDay <= dim) days.push(startDay);
  days = [...new Set(days)].sort((a, b) => a - b);
  if (r.bysetpos && days.length) {
    const pick = [];
    for (const p of r.bysetpos) {
      const x = p > 0 ? days[p - 1] : days[days.length + p];
      if (x) pick.push(x);
    }
    days = [...new Set(pick)].sort((a, b) => a - b);
  }
  return days;
}

// Every start (naive time) of a repeating event up to `endNaive`, counting from the first one.
function expandRule(startNaive, zone, allDay, ruleText, endNaive) {
  const r = {};
  for (const kv of ruleText.split(";")) {
    const k = kv.indexOf("=");
    if (k > 0) r[kv.slice(0, k).toUpperCase()] = kv.slice(k + 1).toUpperCase();
  }
  const freq = r.FREQ;
  if (!["DAILY", "WEEKLY", "MONTHLY", "YEARLY"].includes(freq)) return [startNaive];
  const interval = Math.max(1, parseInt(r.INTERVAL || "1", 10) || 1);
  const count = r.COUNT ? Math.max(1, parseInt(r.COUNT, 10) || 1) : Infinity;
  let until = Infinity;
  if (r.UNTIL) {
    const m = r.UNTIL.match(/^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z)?)?$/);
    if (m) {
      const nv = Date.UTC(+m[1], +m[2] - 1, +m[3], m[4] ? +m[4] : 23, m[5] ? +m[5] : 59, m[6] ? +m[6] : 59);
      until = m[7] && !allDay ? utcToNaive(nv, zone) : nv;
    }
  }
  const spec = {
    byday: r.BYDAY
      ? r.BYDAY.split(",").map((x) => {
          const m = x.match(/^([+-]?\d+)?(SU|MO|TU|WE|TH|FR|SA)$/);
          return m ? { n: m[1] ? +m[1] : 0, wd: WEEKDAYS[m[2]] } : null;
        }).filter(Boolean)
      : null,
    bymonthday: r.BYMONTHDAY ? r.BYMONTHDAY.split(",").map(Number).filter((n) => n && Math.abs(n) <= 31) : null,
    bymonth: r.BYMONTH ? r.BYMONTH.split(",").map(Number).filter((n) => n >= 1 && n <= 12) : null,
    bysetpos: r.BYSETPOS ? r.BYSETPOS.split(",").map(Number).filter((n) => n) : null,
  };
  const tod = ((startNaive % DAY_MS) + DAY_MS) % DAY_MS;
  const s = new Date(startNaive);
  const sy = s.getUTCFullYear();
  const sm = s.getUTCMonth();
  const sd = s.getUTCDate();
  const out = [];
  let n = 0;
  const stop = Math.min(until, endNaive);
  for (let k = 0; k < 20000; k++) {
    let cands = [];
    if (freq === "DAILY") {
      const d = startNaive - tod + k * interval * DAY_MS;
      if (d > stop) break;
      const dt = new Date(d);
      if (spec.bymonth && !spec.bymonth.includes(dt.getUTCMonth() + 1)) continue;
      if (spec.byday && !spec.byday.some((b) => b.wd === dt.getUTCDay())) continue;
      if (spec.bymonthday && !spec.bymonthday.includes(dt.getUTCDate())) continue;
      cands = [d];
    } else if (freq === "WEEKLY") {
      const wkst = WEEKDAYS[r.WKST] ?? 1;
      const day0 = startNaive - tod;
      const back = (new Date(day0).getUTCDay() - wkst + 7) % 7;
      const ws = day0 - back * DAY_MS + k * interval * 7 * DAY_MS;
      if (ws > stop) break;
      const wds = spec.byday ? spec.byday.map((b) => b.wd) : [new Date(day0).getUTCDay()];
      for (let i = 0; i < 7; i++) {
        const d = ws + i * DAY_MS;
        if (wds.includes(new Date(d).getUTCDay())) cands.push(d);
      }
      if (spec.bymonth) cands = cands.filter((d) => spec.bymonth.includes(new Date(d).getUTCMonth() + 1));
    } else if (freq === "MONTHLY") {
      const y = sy + Math.floor((sm + k * interval) / 12);
      const mo = (sm + k * interval) % 12;
      if (Date.UTC(y, mo, 1) > stop) break;
      if (spec.bymonth && !spec.bymonth.includes(mo + 1)) continue;
      cands = monthDays(y, mo, spec, sd).map((d) => Date.UTC(y, mo, d));
    } else {
      const y = sy + k * interval;
      if (Date.UTC(y, 0, 1) > stop) break;
      const months = spec.bymonth ? spec.bymonth.map((m) => m - 1) : [sm];
      for (const mo of months) {
        const sub = spec.byday || spec.bymonthday ? spec : { ...spec, byday: null, bymonthday: null };
        for (const d of monthDays(y, mo, sub, sd)) cands.push(Date.UTC(y, mo, d));
      }
      cands.sort((a, b) => a - b);
    }
    for (const d of cands) {
      const t = d + tod;
      if (t < startNaive) continue;
      if (t > until || t > endNaive || n >= count) return out;
      n++;
      out.push(t);
    }
    if (n >= count) break;
  }
  return out;
}

// Turns a calendar file into rows: [{key, title, start_utc, end_utc, all_day, location, notes, is_private}].
function feedRows(text, hubZone, nowMs) {
  const { evs, calTz } = icsEvents(text);
  const floatZone = pickZone(calTz, hubZone);
  const winStart = nowMs - FEED_PAST_DAYS * DAY_MS;
  const winEnd = nowMs + FEED_AHEAD_DAYS * DAY_MS;
  const iso = (ms) => new Date(ms).toISOString().slice(0, 19) + "Z";
  // Changed single dates of a repeating event, so the original date isn't shown as well.
  const moved = new Map();
  for (const e of evs) {
    if (!e.recurrenceId || !e.uid) continue;
    const t = icsTime(e.recurrenceId, floatZone);
    if (!t) continue;
    const key = t.allDay ? "d" + t.naive : "t" + naiveToUtc(t.naive, t.zone);
    if (!moved.has(e.uid)) moved.set(e.uid, new Set());
    moved.get(e.uid).add(key);
  }
  const rows = [];
  for (const e of evs) {
    if (e.status === "CANCELLED") continue;
    const st = icsTime(e.start, floatZone);
    if (!st) continue;
    const zone = st.allDay ? hubZone : st.zone;
    let durMs = 0;
    const en = icsTime(e.end, floatZone);
    if (en) {
      durMs = st.allDay ? en.naive - st.naive : naiveToUtc(en.naive, en.zone) - naiveToUtc(st.naive, st.zone);
    } else if (e.duration) durMs = icsDuration(e.duration) || 0;
    if (st.allDay && durMs < DAY_MS) durMs = DAY_MS;
    if (durMs < 0) durMs = 0;
    const endNaive = utcToNaive(winEnd, zone) + DAY_MS;
    let starts = e.rrule && !e.recurrenceId ? expandRule(st.naive, zone, st.allDay, e.rrule, endNaive) : [st.naive];
    for (const rd of e.rdates) starts.push(...icsTimeList(rd, zone));
    const ex = new Set();
    for (const x of e.exdates) for (const t of icsTimeList(x, zone)) ex.add(st.allDay ? Math.floor(t / DAY_MS) * DAY_MS : t);
    const skip = moved.get(e.uid);
    starts = [...new Set(starts)].sort((a, b) => a - b);
    const title = (e.title || "").slice(0, 200) || "Busy";
    const base = {
      title,
      location: (e.location || "").slice(0, 300),
      notes: (e.notes || "").slice(0, 1000),
      is_private: e.cls === "PRIVATE" || e.cls === "CONFIDENTIAL" ? 1 : 0,
    };
    for (const s of starts) {
      if (ex.has(st.allDay ? Math.floor(s / DAY_MS) * DAY_MS : s)) continue;
      if (!e.recurrenceId && skip) {
        const key = st.allDay ? "d" + s : "t" + naiveToUtc(s, zone);
        if (skip.has(key)) continue;
      }
      if (st.allDay) {
        // One all-day row per day, so a three-day camp shows on all three days.
        const days = Math.min(31, Math.max(1, Math.round(durMs / DAY_MS)));
        for (let i = 0; i < days; i++) {
          const dayUtc = naiveToUtc(s + i * DAY_MS, zone);
          if (dayUtc < winStart - DAY_MS || dayUtc > winEnd) continue;
          rows.push({ key: (e.uid || title) + "|" + iso(dayUtc), ...base, start_utc: iso(dayUtc), end_utc: null, all_day: 1 });
        }
      } else {
        const su = naiveToUtc(s, zone);
        if (su + durMs < winStart || su > winEnd) continue;
        rows.push({ key: (e.uid || title) + "|" + iso(su), ...base, start_utc: iso(su), end_utc: durMs ? iso(su + durMs) : null, all_day: 0 });
      }
      if (rows.length >= FEED_MAX_ROWS * 2) break;
    }
  }
  rows.sort((a, b) => (a.start_utc < b.start_utc ? -1 : a.start_utc > b.start_utc ? 1 : 0));
  // Keep the nearest ones when a calendar has a huge number of events.
  if (rows.length > FEED_MAX_ROWS) {
    const nowIso = iso(nowMs - DAY_MS);
    const ahead = rows.filter((x) => x.start_utc >= nowIso).slice(0, FEED_MAX_ROWS);
    const room = FEED_MAX_ROWS - ahead.length;
    const past = room > 0 ? rows.filter((x) => x.start_utc < nowIso).slice(-room) : [];
    return [...past, ...ahead];
  }
  return rows;
}

function hubZone(tz) {
  const z = String(tz || "");
  return z && zoneOk(z) ? z : "America/Chicago";
}

// Reads one calendar link and brings the stored copy up to date. Only rows that changed are written.
async function refreshFeed(env, feed, tz) {
  const now = Date.now();
  await env.DB.prepare("UPDATE calendar_feeds SET fetched_at = ?2 WHERE id = ?1").bind(feed.id, now).run();
  const got = await fetchFeedText(feed.url);
  if (got.error) {
    await env.DB.prepare("UPDATE calendar_feeds SET status = ?2 WHERE id = ?1").bind(feed.id, got.error).run();
    return { error: got.error };
  }
  let rows;
  try {
    rows = feedRows(got.text, hubZone(tz), now);
  } catch (e) {
    await env.DB.prepare("UPDATE calendar_feeds SET status = 'not_calendar' WHERE id = ?1").bind(feed.id).run();
    return { error: "not_calendar" };
  }
  const want = new Map();
  for (const r of rows) {
    const rid = "fe-" + (await sha(feed.id + "|" + JSON.stringify([r.key, r.title, r.start_utc, r.end_utc, r.all_day, r.location, r.notes, r.is_private]))).slice(0, 24);
    want.set(rid, r);
  }
  const have = new Set((await env.DB.prepare("SELECT id FROM feed_events WHERE feed_id = ?1").bind(feed.id).all()).results.map((x) => x.id));
  const stmts = [];
  for (const old of have) if (!want.has(old)) stmts.push(env.DB.prepare("DELETE FROM feed_events WHERE id = ?1").bind(old));
  for (const [rid, r] of want) {
    if (have.has(rid)) continue;
    stmts.push(
      env.DB.prepare(
        "INSERT OR REPLACE INTO feed_events(id, feed_id, household_id, title, start_utc, end_utc, all_day, location, notes, is_private) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
      ).bind(rid, feed.id, feed.household_id, r.title, r.start_utc, r.end_utc, r.all_day, r.location, r.notes, r.is_private)
    );
  }
  stmts.push(env.DB.prepare("UPDATE calendar_feeds SET status = '', ok_at = ?2, event_count = ?3 WHERE id = ?1").bind(feed.id, now, want.size));
  for (let i = 0; i < stmts.length; i += 80) await env.DB.batch(stmts.slice(i, i + 80));
  return { ok: true, events: want.size };
}

// Called when the hub's events are read: links not read in the last hour are read again in the background.
async function refreshDueFeeds(env, household, ctx) {
  const due = await env.DB.prepare("SELECT id, household_id, url FROM calendar_feeds WHERE household_id = ?1 AND fetched_at < ?2 LIMIT ?3")
    .bind(household.id, Date.now() - FEED_REFRESH_MS, FEED_MAX)
    .all();
  if (!due.results.length) return;
  const work = (async () => {
    for (const f of due.results) await refreshFeed(env, f, household.tz);
  })();
  if (ctx) ctx.waitUntil(work);
  else await work;
}

function feedOut(r, parent) {
  let source = "";
  try {
    source = new URL(r.url).hostname;
  } catch {}
  const out = {
    id: r.id,
    name: r.name,
    who: parseList(r.who),
    source,
    status: r.status || "",
    message: feedMessage(r.status),
    events: String(r.event_count || 0),
    updated_at: r.ok_at ? new Date(r.ok_at).toISOString() : "",
    created_at: isoOut(r.created_at),
  };
  if (parent) out.url = r.url;
  return out;
}

function feedWho(env, hid, raw) {
  const list = Array.isArray(raw) ? raw.map(String).slice(0, 12) : [];
  if (!list.length) return Promise.resolve([]);
  return env.DB.prepare(`SELECT id FROM members WHERE household_id = ?1 AND id IN (${list.map((_, i) => "?" + (i + 2)).join(",")})`)
    .bind(hid, ...list)
    .all()
    .then((r) => r.results.map((x) => x.id));
}

async function calendars(env, me, request, rest, action, ctx) {
  const hid = me.household.id;
  const parent = me.member.role === "parent";
  const m = request.method;
  const parentOnly = () => err(403, "parents_only", { message: "Only a parent can change the hub's calendar links." });
  if (!rest && m === "GET") {
    const rows = await env.DB.prepare("SELECT * FROM calendar_feeds WHERE household_id = ?1 ORDER BY created_at").bind(hid).all();
    return json({ calendars: rows.results.map((r) => feedOut(r, parent)), can_edit: parent, max: FEED_MAX });
  }
  if (!rest && m === "POST") {
    if (!parent) return parentOnly();
    const b = await body(request);
    const url = cleanFeedUrl(b.url);
    if (!url) return err(400, "bad_link", { message: "Paste the calendar's iCal link. It starts with https:// or webcal://." });
    const name = cleanName(b.name) || "Calendar";
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM calendar_feeds WHERE household_id = ?1").bind(hid).first();
    if (count.n >= FEED_MAX) return err(409, "too_many_calendars", { message: `A hub can show up to ${FEED_MAX} calendar links.` });
    const dup = await env.DB.prepare("SELECT id FROM calendar_feeds WHERE household_id = ?1 AND url = ?2").bind(hid, url).first();
    if (dup) return err(409, "already_added", { message: "That calendar is already on the hub." });
    if (await limited(env, "feedadd:" + hid, 20, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
    const got = await fetchFeedText(url);
    if (got.error) return err(400, got.error, { message: feedMessage(got.error) });
    const fid = id("cal");
    const who = await feedWho(env, hid, b.who);
    await env.DB.prepare("INSERT INTO calendar_feeds(id, household_id, name, url, who, created_by) VALUES (?1,?2,?3,?4,?5,?6)")
      .bind(fid, hid, name, url, JSON.stringify(who), me.member.id)
      .run();
    const res = await refreshFeed(env, { id: fid, household_id: hid, url }, me.household.tz);
    const r = await env.DB.prepare("SELECT * FROM calendar_feeds WHERE id = ?1").bind(fid).first();
    return json({ ok: !res.error, calendar: feedOut(r, true) });
  }
  if (!rest) return err(405, "method_not_allowed");
  const r = await env.DB.prepare("SELECT * FROM calendar_feeds WHERE id = ?1 AND household_id = ?2").bind(rest, hid).first();
  if (!r) return err(404, "not_found");
  if (action === "refresh" && m === "POST") {
    if (!parent) return parentOnly();
    if (await limited(env, "feedrefresh:" + hid, 30, 3600)) return err(429, "too_many", { message: "Too many tries. Wait a bit and try again." });
    await refreshFeed(env, r, me.household.tz);
    const r2 = await env.DB.prepare("SELECT * FROM calendar_feeds WHERE id = ?1").bind(rest).first();
    return json({ ok: !r2.status, calendar: feedOut(r2, true) });
  }
  if (action) return err(404, "not_found");
  if (m === "PATCH" || m === "PUT") {
    if (!parent) return parentOnly();
    const b = await body(request);
    const name = b.name !== undefined ? cleanName(b.name) || r.name : r.name;
    const who = b.who !== undefined ? JSON.stringify(await feedWho(env, hid, b.who)) : r.who;
    await env.DB.prepare("UPDATE calendar_feeds SET name = ?2, who = ?3 WHERE id = ?1").bind(rest, name, who).run();
    const r2 = await env.DB.prepare("SELECT * FROM calendar_feeds WHERE id = ?1").bind(rest).first();
    return json({ ok: true, calendar: feedOut(r2, true) });
  }
  if (m === "DELETE") {
    if (!parent) return parentOnly();
    await env.DB.batch([
      env.DB.prepare("DELETE FROM feed_events WHERE feed_id = ?1").bind(rest),
      env.DB.prepare("DELETE FROM calendar_feeds WHERE id = ?1").bind(rest),
    ]);
    return json({ ok: true });
  }
  return err(405, "method_not_allowed");
}

function feedEventOut(r) {
  return {
    hub_id: r.id,
    id: r.id,
    title: r.title,
    start_utc: r.start_utc,
    end_utc: r.end_utc || "",
    all_day: !!r.all_day,
    who: parseList(r.feed_who),
    location: r.location || "",
    notes: r.notes || "",
    is_private: !!r.is_private,
    repeat_rule: "",
    calendar: r.feed_name,
    calendar_id: r.feed_id,
    read_only: true,
  };
}

// ---------- moving a hub between servers ----------

// Tables that hold a hub, in the order they are written. member-keyed tables are filtered by the hub's members.
const HUB_TABLES = {
  members: { by: "household" },
  identities: { by: "member" },
  sessions: { by: "member" },
  join_codes: { by: "household" },
  join_requests: { by: "household" },
  events: { by: "household" },
  tasks: { by: "household" },
  meals: { by: "household" },
  calendar_feeds: { by: "household" },
  alerts: { by: "household" },
};
const COLUMNS = {
  households: ["id", "hub_code", "name", "tz", "allowed_methods", "created_at"],
  members: ["id", "household_id", "name", "role", "is_owner", "status", "created_at", "color", "pin_hash", "pin_salt", "pin_until", "pin_off", "pin_misses", "pin_wait_until", "pin_locked", "teen", "may_link", "kid_email", "remove_at", "remove_by"],
  identities: ["id", "member_id", "provider", "subject", "email", "created_at"],
  sessions: ["token_hash", "member_id", "device", "created_at", "last_seen", "kind", "name"],
  join_codes: ["code", "household_id", "role", "name", "needs_approval", "uses_left", "created_by", "expires_at", "created_at", "member_id", "purpose"],
  alerts: ["id", "household_id", "kind", "text", "about", "created_at"],
  join_requests: ["id", "household_id", "member_id", "method", "email", "status", "decided_by", "created_at", "decided_at"],
  events: ["id", "household_id", "title", "start_utc", "end_utc", "all_day", "who", "location", "notes", "is_private", "repeat_rule", "created_by", "created_at"],
  tasks: ["id", "household_id", "title", "who", "repeat", "done_day", "streak", "due_day", "created_day"],
  meals: ["household_id", "day", "meal", "text"],
  calendar_feeds: ["id", "household_id", "name", "url", "who", "created_by", "created_at"],
};

// forMove keeps sign-ins (session hashes, sign-in identities) so every device keeps working on the new server.
// Without it (a family's own download), only the family's content is included.
async function exportHub(env, hid, forMove) {
  const hh = await env.DB.prepare(`SELECT ${COLUMNS.households.join(", ")} FROM households WHERE id = ?1`).bind(hid).first();
  if (!hh) return null;
  const out = { format: EXPORT_FORMAT, version: 1, exported_at: new Date().toISOString(), household: hh };
  for (const [t, spec] of Object.entries(HUB_TABLES)) {
    if (!forMove && (t === "sessions" || t === "identities" || t === "join_codes" || t === "join_requests" || t === "alerts")) continue;
    const cols = COLUMNS[t].join(", ");
    const q =
      spec.by === "household"
        ? `SELECT ${cols} FROM ${t} WHERE household_id = ?1`
        : `SELECT ${cols} FROM ${t} WHERE member_id IN (SELECT id FROM members WHERE household_id = ?1)`;
    out[t] = (await env.DB.prepare(q).bind(hid).all()).results;
  }
  return out;
}

async function deleteHubRows(env, hid) {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE member_id IN (SELECT id FROM members WHERE household_id = ?1)").bind(hid),
    env.DB.prepare("DELETE FROM identities WHERE member_id IN (SELECT id FROM members WHERE household_id = ?1)").bind(hid),
    env.DB.prepare("DELETE FROM join_requests WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM join_codes WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM events WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM tasks WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM meals WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM export_links WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM feed_events WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM calendar_feeds WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM alerts WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM members WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM households WHERE id = ?1").bind(hid),
  ]);
}

async function importHub(env, request, hosted) {
  if (hosted) return err(400, "not_here", { message: "Hubs can only be moved to your own server or iCloud." });
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "import:" + ip, 10, 3600)) return err(429, "too_many");
  const b = await body(request);
  if (!inICloud(env)) {
    if (!env.SETUP_KEY) return err(503, "setup_key_missing", { message: "This server isn't finished. Run the Oikosly setup again." });
    if (!(await sameSecret(b.setup_key, env.SETUP_KEY))) return err(403, "setup_key_wrong", { message: "That setup key doesn't match this server." });
  }
  if ((await householdCount(env)) > 0) return err(409, "hub_exists", { message: "This server already has a hub." });
  const d = b.data || {};
  if (d.format !== EXPORT_FORMAT || !d.household || !String(d.household.id || "").startsWith("hh_")) return err(400, "bad_data");
  const hid = d.household.id;
  const memberIds = new Set((d.members || []).filter((m) => m.household_id === hid).map((m) => m.id));
  const stmts = [];
  const ins = (t, row) => {
    const cols = COLUMNS[t].filter((c) => row[c] !== undefined);
    const ph = cols.map((_, i) => "?" + (i + 1)).join(", ");
    stmts.push(env.DB.prepare(`INSERT INTO ${t}(${cols.join(", ")}) VALUES (${ph})`).bind(...cols.map((c) => row[c])));
  };
  const hhRow = { ...d.household, hub_code: cleanHubCode(d.household.hub_code) || newHubCode() };
  ins("households", hhRow);
  for (const t of Object.keys(HUB_TABLES)) {
    for (const row of d[t] || []) {
      if (HUB_TABLES[t].by === "household" && row.household_id !== hid) continue;
      if (HUB_TABLES[t].by === "member" && !memberIds.has(row.member_id)) continue;
      if (t === "calendar_feeds") {
        const link = cleanFeedUrl(row.url);
        if (link) ins(t, { ...row, url: link });
        continue;
      }
      ins(t, row);
    }
  }
  try {
    for (let i = 0; i < stmts.length; i += 80) await env.DB.batch(stmts.slice(i, i + 80));
  } catch (e) {
    await deleteHubRows(env, hid);
    return err(400, "import_failed", { message: "The hub couldn't be moved in. Nothing was changed on the old server." });
  }
  await reportHub(env, hid, new URL(request.url).origin);
  return json({ ok: true, household: await loadHousehold(env, hid, false), members: memberIds.size });
}

async function markMoved(env, me, request) {
  const no = await needAdmin(env, me);
  if (no) return no;
  const b = await body(request);
  const to = String(b.to || "").trim();
  let target = "icloud";
  if (to !== "icloud") {
    let u;
    try {
      u = new URL(to);
    } catch {
      return err(400, "bad_target");
    }
    if (u.protocol !== "https:") return err(400, "bad_target");
    // Make sure the new server really has the hub before clearing it here.
    let ok = false;
    try {
      const r = await fetch(u.origin + "/v1/has-household/" + encodeURIComponent(me.household.id));
      ok = r.ok && (await r.json()).ok === true;
    } catch {}
    if (!ok) return err(409, "not_moved_yet", { message: "The new server doesn't have your hub yet, so nothing here was cleared." });
    target = u.origin;
  } else if (b.confirm !== true) {
    return err(400, "confirm_needed");
  }
  const hid = me.household.id;
  // Every device's sign-in is remembered (as a hash) so each device is sent to the new home.
  await env.DB.prepare(
    "INSERT OR REPLACE INTO moved(token_hash, moved_to, at) SELECT token_hash, ?2, datetime('now') FROM sessions WHERE member_id IN (SELECT id FROM members WHERE household_id = ?1)"
  )
    .bind(hid, target)
    .run();
  await deleteHubRows(env, hid);
  await env.DB.prepare("DELETE FROM moved WHERE at < datetime('now', '-180 days')").run();
  return json({ ok: true, moved_to: target });
}

// ---------- hub data (same shapes as the original hub) ----------

async function people(env, householdId) {
  const rows = await env.DB.prepare(
    "SELECT id, name, role, color FROM members WHERE household_id = ?1 AND status = 'active' ORDER BY is_owner DESC, created_at"
  )
    .bind(householdId)
    .all();
  return [...rows.results.map((r) => ({ id: r.id, name: r.name, role: r.role, color: r.color || "" })), { id: "family", name: "Family", color: "8a96ab" }];
}

async function apiMe(env, me) {
  if (me.member.status === "pending") return json({ pending: true, me: { id: me.member.id, name: me.member.name }, household: me.household, people: [] });
  return json({
    me: { id: me.member.id, name: me.member.name, role: me.member.role, is_owner: me.member.is_owner },
    household: me.household,
    people: me.household.expired ? [] : await people(env, me.household.id),
    calview: "",
  });
}

function eventOut(r) {
  return {
    hub_id: r.id,
    id: r.id,
    title: r.title,
    start_utc: r.start_utc,
    end_utc: r.end_utc || "",
    all_day: !!r.all_day,
    who: parseList(r.who),
    location: r.location || "",
    notes: r.notes || "",
    is_private: !!r.is_private,
    repeat_rule: r.repeat_rule || "",
  };
}

async function events(env, me, request, url, rest, ctx) {
  const hh = me.household.id;
  const m = request.method;
  if (!rest && m === "GET") {
    const from = url.searchParams.get("from") || new Date(Date.now() - 7 * 86400e3).toISOString();
    const to = url.searchParams.get("to") || new Date(Date.now() + 30 * 86400e3).toISOString();
    const rows = await env.DB.prepare(
      "SELECT * FROM events WHERE household_id = ?1 AND ((start_utc >= ?2 AND start_utc <= ?3) OR repeat_rule != '') ORDER BY start_utc LIMIT 2000"
    )
      .bind(hh, from, to)
      .all();
    await refreshDueFeeds(env, me.household, ctx);
    const fr = await env.DB.prepare(
      "SELECT fe.*, cf.who AS feed_who, cf.name AS feed_name FROM feed_events fe JOIN calendar_feeds cf ON cf.id = fe.feed_id WHERE fe.household_id = ?1 AND fe.start_utc >= ?2 AND fe.start_utc <= ?3 ORDER BY fe.start_utc LIMIT 3000"
    )
      .bind(hh, from, to)
      .all();
    return json({ events: rows.results.map(eventOut).concat(fr.results.map(feedEventOut)) });
  }
  if (!rest && m === "POST") {
    const b = await body(request);
    const title = String(b.title || "").trim().slice(0, 200);
    if (!title || !b.start_utc) return err(400, "title_and_start_needed");
    const eid = id("ev");
    await env.DB.prepare(
      "INSERT INTO events(id, household_id, title, start_utc, end_utc, all_day, who, location, notes, is_private, repeat_rule, created_by) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"
    )
      .bind(
        eid,
        hh,
        title,
        String(b.start_utc),
        b.end_utc ? String(b.end_utc) : null,
        b.all_day ? 1 : 0,
        JSON.stringify(Array.isArray(b.who) ? b.who.map(String) : []),
        String(b.location || "").slice(0, 300),
        String(b.notes || "").slice(0, 4000),
        b.is_private ? 1 : 0,
        ["daily", "weekdays", "weekly"].includes(b.repeat_rule) ? b.repeat_rule : "",
        me.member.id
      )
      .run();
    const r = await env.DB.prepare("SELECT * FROM events WHERE id = ?1").bind(eid).first();
    return json({ ok: true, event: eventOut(r) });
  }
  if (rest && rest.startsWith("fe-")) {
    return err(403, "read_only", { message: "This comes from a calendar link. Change it in the calendar it came from." });
  }
  if (rest) {
    const r = await env.DB.prepare("SELECT * FROM events WHERE id = ?1 AND household_id = ?2").bind(rest, hh).first();
    if (!r) return err(404, "not_found");
    if (m === "DELETE") {
      await env.DB.prepare("DELETE FROM events WHERE id = ?1").bind(rest).run();
      return json({ ok: true });
    }
    if (m === "PUT" || m === "PATCH") {
      const b = await body(request);
      const next = {
        title: b.title !== undefined ? String(b.title).trim().slice(0, 200) || r.title : r.title,
        start_utc: b.start_utc !== undefined ? String(b.start_utc) : r.start_utc,
        end_utc: b.end_utc !== undefined ? (b.end_utc ? String(b.end_utc) : null) : r.end_utc,
        all_day: b.all_day !== undefined ? (b.all_day ? 1 : 0) : r.all_day,
        who: b.who !== undefined ? JSON.stringify(Array.isArray(b.who) ? b.who.map(String) : []) : r.who,
        location: b.location !== undefined ? String(b.location).slice(0, 300) : r.location,
        notes: b.notes !== undefined ? String(b.notes).slice(0, 4000) : r.notes,
        is_private: b.is_private !== undefined ? (b.is_private ? 1 : 0) : r.is_private,
        repeat_rule: b.repeat_rule !== undefined ? (["daily", "weekdays", "weekly"].includes(b.repeat_rule) ? b.repeat_rule : "") : r.repeat_rule,
      };
      await env.DB.prepare(
        "UPDATE events SET title=?2, start_utc=?3, end_utc=?4, all_day=?5, who=?6, location=?7, notes=?8, is_private=?9, repeat_rule=?10 WHERE id=?1"
      )
        .bind(rest, next.title, next.start_utc, next.end_utc, next.all_day, next.who, next.location, next.notes, next.is_private, next.repeat_rule)
        .run();
      return json({ ok: true });
    }
  }
  return err(405, "method_not_allowed");
}

function taskOut(r) {
  return {
    id: r.id,
    title: r.title,
    who: r.who,
    repeat: r.repeat || "",
    done_day: r.done_day || "",
    streak: String(r.streak || 0),
    due_day: r.due_day || "",
    created_day: r.created_day || "",
  };
}

async function tasks(env, me, request, rest) {
  const hh = me.household.id;
  const m = request.method;
  if (!rest && m === "GET") {
    const rows = await env.DB.prepare("SELECT * FROM tasks WHERE household_id = ?1 ORDER BY created_day, rowid").bind(hh).all();
    return json({ tasks: rows.results.map(taskOut) });
  }
  if (!rest && m === "POST") {
    const b = await body(request);
    const title = String(b.title || "").trim().slice(0, 200);
    const who = String(b.who || "").slice(0, 60);
    if (!title || !who) return err(400, "title_and_who_needed");
    const tid = id("t");
    const rep = ["daily", "weekly"].includes(b.repeat) ? b.repeat : null;
    await env.DB.prepare("INSERT INTO tasks(id, household_id, title, who, repeat, due_day, created_day) VALUES (?1,?2,?3,?4,?5,?6,?7)")
      .bind(tid, hh, title, who, rep, b.due_day ? String(b.due_day).slice(0, 10) : null, today())
      .run();
    const r = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?1").bind(tid).first();
    return json({ ok: true, task: taskOut(r) });
  }
  if (rest) {
    const r = await env.DB.prepare("SELECT * FROM tasks WHERE id = ?1 AND household_id = ?2").bind(rest, hh).first();
    if (!r) return err(404, "not_found");
    if (m === "DELETE") {
      await env.DB.prepare("DELETE FROM tasks WHERE id = ?1").bind(rest).run();
      return json({ ok: true });
    }
    if (m === "PUT" || m === "PATCH") {
      const b = await body(request);
      if (b.done !== undefined) {
        const day = String(b.day || today()).slice(0, 10);
        if (b.done) {
          const streak = r.done_day && r.done_day !== day ? (r.streak || 0) + 1 : r.streak || 1;
          await env.DB.prepare("UPDATE tasks SET done_day = ?2, streak = ?3 WHERE id = ?1").bind(rest, day, streak).run();
        } else {
          await env.DB.prepare("UPDATE tasks SET done_day = NULL WHERE id = ?1").bind(rest).run();
        }
      }
      if (b.title !== undefined || b.who !== undefined || b.repeat !== undefined) {
        await env.DB.prepare("UPDATE tasks SET title = ?2, who = ?3, repeat = ?4 WHERE id = ?1")
          .bind(
            rest,
            b.title !== undefined ? String(b.title).trim().slice(0, 200) || r.title : r.title,
            b.who !== undefined ? String(b.who).slice(0, 60) : r.who,
            b.repeat !== undefined ? (["daily", "weekly"].includes(b.repeat) ? b.repeat : null) : r.repeat
          )
          .run();
      }
      return json({ ok: true });
    }
  }
  return err(405, "method_not_allowed");
}

async function meals(env, me, request, url) {
  const hh = me.household.id;
  if (request.method === "GET") {
    const from = (url.searchParams.get("from") || today()).slice(0, 10);
    const to = (url.searchParams.get("to") || from).slice(0, 10);
    const rows = await env.DB.prepare("SELECT day, meal, text FROM meals WHERE household_id = ?1 AND day >= ?2 AND day <= ?3 ORDER BY day").bind(hh, from, to).all();
    return json({ meals: rows.results });
  }
  if (request.method === "PUT" || request.method === "POST") {
    const b = await body(request);
    const day = String(b.day || today()).slice(0, 10);
    const meal = ["breakfast", "lunch", "dinner"].includes(b.meal) ? b.meal : "dinner";
    const text = String(b.text || "").slice(0, 300);
    await env.DB.prepare("INSERT OR REPLACE INTO meals(household_id, day, meal, text) VALUES (?1, ?2, ?3, ?4)").bind(hh, day, meal, text).run();
    return json({ ok: true });
  }
  return err(405, "method_not_allowed");
}

// ---------- email (test server admin only) ----------

function adminEmail(env) {
  return env.ADMIN_EMAIL || DEFAULT_ADMIN_EMAIL;
}

async function sendMail(env, subject, text) {
  if (!env.SEND) return false;
  const from = env.MAIL_FROM || DEFAULT_MAIL_FROM;
  const to = adminEmail(env);
  const raw = [
    `From: Oikosly <${from}>`,
    `To: <${to}>`,
    `Subject: ${subject.replace(/[\r\n]+/g, " ")}`,
    `Message-ID: <${crypto.randomUUID()}@oikosly.com>`,
    `Date: ${new Date().toUTCString()}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: 8bit",
    "",
    text,
  ].join("\r\n");
  try {
    await env.SEND.send(new EmailMessage(from, to, raw));
    return true;
  } catch (e) {
    return false;
  }
}

// Hourly: email the admin about test hubs that ran out since the last check. Nothing is deleted.
async function expiryCheck(env, origin) {
  const rows = (
    await env.DB.prepare(
      `SELECT h.id, h.name, h.expires_at,
              (SELECT name FROM members WHERE household_id = h.id AND is_owner = 1 LIMIT 1) AS organizer,
              (SELECT COUNT(*) FROM members WHERE household_id = h.id AND status = 'active') AS people
         FROM households h
        WHERE h.expires_at IS NOT NULL AND h.expires_at <= datetime('now') AND h.expired_notice IS NULL`
    ).all()
  ).results;
  if (!rows.length) return 0;
  const lines = rows.map((r) => `- ${r.name} (set up by ${r.organizer || "unknown"}, ${r.people} ${r.people === 1 ? "person" : "people"}), ran out ${isoOut(r.expires_at).slice(0, 10)}`);
  const text =
    `${rows.length === 1 ? "A test server hub has" : rows.length + " test server hubs have"} run out of time:\n\n${lines.join("\n")}\n\n` +
    `The family can't get in now, but nothing has been deleted.\n` +
    `To add more time, make a download link for them, or delete a hub, open ${origin}/admin\n`;
  const sent = await sendMail(env, rows.length === 1 ? `Oikosly test hub ran out: ${rows[0].name}` : `${rows.length} Oikosly test hubs ran out`, text);
  if (sent) {
    await env.DB.batch(rows.map((r) => env.DB.prepare("UPDATE households SET expired_notice = datetime('now') WHERE id = ?1").bind(r.id)));
  }
  return rows.length;
}

// ---------- admin (test server only) ----------

async function adminFrom(env, request) {
  const t = cookieFrom(request, "oik_admin");
  if (!t) return false;
  const row = await env.DB.prepare("SELECT token_hash FROM admin_sessions WHERE token_hash = ?1 AND expires_at > datetime('now')").bind(await sha(t)).first();
  return !!row;
}

async function adminLoginLink(env, request, origin) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "adminlink", 6, 3600)) return err(429, "too_many", { message: "Too many sign-in emails. Try again in an hour." });
  if (await limited(env, "adminlink:" + ip, 3, 600)) return err(429, "too_many", { message: "Wait a few minutes and try again." });
  if (!env.SEND) return err(503, "email_not_set_up", { message: "Email isn't connected to this server yet." });
  const t = newToken();
  await env.DB.prepare("INSERT INTO admin_links(token_hash, expires_at) VALUES (?1, ?2)").bind(await sha(t), sqlTime(Date.now() + 15 * 60e3)).run();
  const ok = await sendMail(
    env,
    "Your Oikosly admin sign-in link",
    `Someone asked to sign in to the Oikosly test server admin page.\n\nOpen this link within 15 minutes to sign in:\n${origin}/admin/login?t=${t}\n\nIf this wasn't you, ignore this email.\n`
  );
  if (!ok) return err(502, "email_failed", { message: "The email didn't send. Try again in a minute." });
  return json({ ok: true, sent_to: adminEmail(env).replace(/^(.).*(@.*)$/, "$1…$2") });
}

// The emailed link opens a small page with a Sign in button, and the button (a POST from this same site)
// uses up the link and sets the cookie. Two reasons: mail apps and link scanners that open links ahead of
// time can't use up the link, and the cookie is set on a same-site step, so it sticks in any browser.
async function adminLoginPage(env, url) {
  const t = url.searchParams.get("t") || "";
  const row = t ? await env.DB.prepare("SELECT token_hash FROM admin_links WHERE token_hash = ?1 AND used = 0 AND expires_at > datetime('now')").bind(await sha(t)).first() : null;
  if (!row) return html(adminShell("<h1>Link expired</h1><p>That sign-in link has expired or was already used. <a href=\"/admin\">Get a new one</a>.</p>"), 401);
  return html(adminShell(`<h1>Oikosly test server</h1><p class="muted">Sign in to the admin page in this browser.</p>
<form method="post" action="/admin/login"><input type="hidden" name="t" value="${esc(t)}"><p><button type="submit">Sign in</button></p></form>`));
}

async function adminLogin(env, request) {
  let t = "";
  try { t = String((await request.formData()).get("t") || ""); } catch {}
  const h = await sha(t);
  const row = t ? await env.DB.prepare("SELECT token_hash FROM admin_links WHERE token_hash = ?1 AND used = 0 AND expires_at > datetime('now')").bind(h).first() : null;
  if (!row) return html(adminShell("<h1>Link expired</h1><p>That sign-in link has expired or was already used. <a href=\"/admin\">Get a new one</a>.</p>"), 401);
  const s = newToken();
  await env.DB.batch([
    env.DB.prepare("UPDATE admin_links SET used = 1 WHERE token_hash = ?1").bind(h),
    env.DB.prepare("INSERT INTO admin_sessions(token_hash, expires_at) VALUES (?1, ?2)").bind(await sha(s), sqlTime(Date.now() + 30 * DAY_MS)),
    env.DB.prepare("DELETE FROM admin_links WHERE expires_at < datetime('now', '-1 day')"),
    env.DB.prepare("DELETE FROM admin_sessions WHERE expires_at < datetime('now')"),
  ]);
  return new Response(null, {
    status: 303,
    headers: {
      location: "/admin",
      // Lax, not Strict: the admin API also needs the x-oikosly-admin header, which other sites can't send.
      "set-cookie": `oik_admin=${s}; Path=/; Max-Age=${30 * 86400}; HttpOnly; Secure; SameSite=Lax`,
      "cache-control": "no-store",
    },
  });
}

async function adminLogout(env, request) {
  const t = cookieFrom(request, "oik_admin");
  if (t) await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash = ?1").bind(await sha(t)).run();
  return json({ ok: true }, 200, { "set-cookie": "oik_admin=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" });
}

async function adminOverview(env) {
  const hubs = (
    await env.DB.prepare(
      `SELECT h.id, h.hub_code, h.name, h.created_at, h.expires_at, h.expired_notice,
              (SELECT MAX(s.last_seen) FROM sessions s JOIN members m ON m.id = s.member_id WHERE m.household_id = h.id) AS last_seen
         FROM households h ORDER BY (h.expires_at IS NULL), h.expires_at`
    ).all()
  ).results;
  const members = (await env.DB.prepare("SELECT id, household_id, name, role, is_owner, status FROM members WHERE status != 'removed' ORDER BY is_owner DESC, created_at").all()).results;
  const codes = (await env.DB.prepare("SELECT code, days, uses_left, note, created_at, expires_at FROM server_codes ORDER BY created_at DESC LIMIT 200").all()).results;
  const uses = (
    await env.DB.prepare(
      "SELECT u.code, u.household_id, u.kind, u.days, u.at, h.name AS hub FROM server_code_uses u LEFT JOIN households h ON h.id = u.household_id ORDER BY u.at DESC LIMIT 500"
    ).all()
  ).results;
  for (const h of hubs) if (!h.hub_code) h.hub_code = await hubCodeFor(env, h.id);
  await env.DB.prepare(
    "INSERT OR IGNORE INTO hub_registry(hub_code, name, created_at, storage) SELECT hub_code, name, created_at, 'test' FROM households WHERE hub_code IS NOT NULL"
  ).run();
  const registry = (await env.DB.prepare("SELECT hub_code, name, created_at, storage, last_seen FROM hub_registry ORDER BY created_at DESC LIMIT 2000").all()).results;
  const byHub = {};
  for (const m of members) (byHub[m.household_id] ||= []).push({ name: m.name, role: m.role, organizer: !!m.is_owner, waiting: m.status === "pending" });
  const now = Date.now();
  return json({
    admin_email: adminEmail(env),
    email_ready: !!env.SEND,
    hubs: hubs.map((h) => {
      const ms = parseSql(h.expires_at);
      return {
        id: h.id,
        hub_code: h.hub_code || "",
        name: h.name,
        created_at: isoOut(h.created_at),
        expires_at: isoOut(h.expires_at),
        days_left: h.expires_at ? Math.ceil((ms - now) / DAY_MS) : null,
        expired: h.expires_at ? ms <= now : false,
        emailed: !!h.expired_notice,
        last_seen: isoOut(h.last_seen),
        people: byHub[h.id] || [],
      };
    }),
    registry: registry.map((r) => ({ hub_code: r.hub_code, name: r.name, created_at: isoOut(r.created_at), storage: r.storage, last_seen: isoOut(r.last_seen) })),
    codes: codes.map((c) => ({
      code: fmtCode(c.code),
      days: c.days,
      uses_left: c.uses_left,
      note: c.note || "",
      created_at: isoOut(c.created_at),
      used_by: uses.filter((u) => u.code === c.code).map((u) => ({ hub: u.hub || "(deleted hub)", kind: u.kind, at: isoOut(u.at) })),
    })),
  });
}

async function adminCreateCode(env, request) {
  const b = await body(request);
  const days = [30, 90].includes(parseInt(b.days, 10)) ? parseInt(b.days, 10) : 30;
  const uses = Math.max(1, Math.min(100, parseInt(b.uses, 10) || 1));
  const note = String(b.note || "").trim().slice(0, 80);
  for (let i = 0; i < 5; i++) {
    const code = randomCode(8);
    try {
      await env.DB.prepare("INSERT INTO server_codes(code, days, uses_left, note) VALUES (?1, ?2, ?3, ?4)").bind(code, days, uses, note || null).run();
      return json({ ok: true, code: fmtCode(code), days, uses_left: uses, note });
    } catch {}
  }
  return err(500, "try_again");
}

async function adminDeleteCode(env, code) {
  await env.DB.prepare("DELETE FROM server_codes WHERE code = ?1").bind(cleanCode(code)).run();
  return json({ ok: true });
}

async function adminExtend(env, hid, request) {
  const b = await body(request);
  const days = Math.max(1, Math.min(365, parseInt(b.days, 10) || 30));
  const cur = await env.DB.prepare("SELECT expires_at FROM households WHERE id = ?1").bind(hid).first();
  if (!cur) return err(404, "not_found");
  const next = sqlTime(Math.max(Date.now(), parseSql(cur.expires_at) || 0) + days * DAY_MS);
  await env.DB.batch([
    env.DB.prepare("UPDATE households SET expires_at = ?2, expired_notice = NULL WHERE id = ?1").bind(hid, next),
    env.DB.prepare("INSERT INTO server_code_uses(id, code, household_id, kind, days) VALUES (?1, 'ADMIN', ?2, 'admin', ?3)").bind(id("cu"), hid, days),
  ]);
  return json({ ok: true, expires_at: isoOut(next) });
}

async function adminDownloadLink(env, hid, origin) {
  const hh = await env.DB.prepare("SELECT id FROM households WHERE id = ?1").bind(hid).first();
  if (!hh) return err(404, "not_found");
  const t = newToken();
  const exp = sqlTime(Date.now() + 14 * DAY_MS);
  await env.DB.prepare("INSERT INTO export_links(token_hash, household_id, expires_at) VALUES (?1, ?2, ?3)").bind(await sha(t), hid, exp).run();
  return json({ ok: true, url: `${origin}/download/${t}`, expires_at: isoOut(exp) });
}

async function adminDeleteHub(env, hid, request) {
  const b = await body(request);
  const hh = await env.DB.prepare("SELECT name FROM households WHERE id = ?1").bind(hid).first();
  if (!hh) return err(404, "not_found");
  if (String(b.confirm_name || "").trim() !== hh.name) return err(400, "confirm_name", { message: "Type the hub's name exactly to delete it." });
  await deleteHubRows(env, hid);
  return json({ ok: true });
}

async function download(env, token) {
  const row = await env.DB.prepare("SELECT household_id FROM export_links WHERE token_hash = ?1 AND expires_at > datetime('now')").bind(await sha(token)).first();
  if (!row) return html(adminShell("<h1>Link expired</h1><p>This download link has expired. Ask for a new one.</p>", "Oikosly download"), 404);
  const data = await exportHub(env, row.household_id, false);
  if (!data) return html(adminShell("<h1>Not found</h1><p>This hub is no longer on the test server.</p>", "Oikosly download"), 404);
  const name = String(data.household.name || "hub").replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "") || "hub";
  return new Response(JSON.stringify(data, null, 2), {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "content-disposition": `attachment; filename="oikosly-${name}-${today()}.json"`,
      "cache-control": "no-store",
    },
  });
}

function adminShell(inner, title = "Oikosly test server") {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>${esc(title)}</title><style>
:root{--bg:#10141c;--panel:#171d29;--panel2:#1e2a4a;--focus:#24304d;--text:#eef1f6;--soft:#aab4c6;--muted:#8a96ab;--accent:#8fb0ff;--warn:#ff8f7a;--ok:#8fd6a8;--amber:#f2c66d}
*{box-sizing:border-box}body{margin:0;font:16px/1.45 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
main{max-width:980px;margin:0 auto;padding:24px 18px 60px}h1{font-size:28px;font-weight:700;margin:0 0 4px}h2{font-size:19px;color:var(--soft);margin:28px 0 10px}
.muted{color:var(--muted)}.card{background:var(--panel);border-radius:20px;padding:16px 18px;margin:10px 0}
button{font:inherit;font-weight:600;border:0;border-radius:14px;padding:9px 16px;background:var(--accent);color:#10141c;cursor:pointer}
button.ghost{background:var(--panel2);color:var(--text)}button.ghost:hover,button:focus-visible{outline:3px solid var(--accent);outline-offset:1px}button.danger{background:#5a2630;color:#ffd9d2}
input,select{font:inherit;padding:8px 11px;border:1px solid var(--focus);border-radius:12px;background:var(--panel2);color:var(--text)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:13px;background:#1f3a2c;color:var(--ok)}
.pill.bad{background:#46232a;color:var(--warn)}.pill.soon{background:#463a1f;color:var(--amber)}code{font:15px ui-monospace,Menlo,monospace;background:var(--panel2);padding:2px 7px;border-radius:8px}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:7px 6px;border-bottom:1px solid var(--focus);vertical-align:top;font-size:15px}th{color:var(--muted);font-weight:600}
.copy{word-break:break-all}a{color:var(--accent)}
</style></head><body><main>${inner}</main></body></html>`;
}

const ADMIN_SIGNED_OUT = `<h1>Oikosly test server</h1><p class="muted">Admin page. Sign in with a one-time link sent to the Oikosly inbox.</p>
<div class="card"><button id="send">Email me a sign-in link</button> <span id="msg" class="muted"></span></div>
<script>
document.getElementById('send').onclick=async()=>{const m=document.getElementById('msg');m.textContent='Sending…';
const r=await fetch('/v1/admin/login-link',{method:'POST',headers:{'x-oikosly-admin':'1'}});const j=await r.json().catch(()=>({}));
m.textContent=r.ok?('Sent to '+j.sent_to+'. Open the link on this device.'):(j.message||'That did not work.');};
</script>`;

const ADMIN_SIGNED_IN = `<div class="row" style="justify-content:space-between"><div><h1>Oikosly test server</h1><div class="muted" id="sub">Loading…</div></div>
<button class="ghost" id="out">Sign out</button></div>
<h2>Make a test server code</h2>
<div class="card row"><label>Adds <select id="days"><option value="30">30 days</option><option value="90">90 days</option></select></label>
<label>Uses <input id="uses" type="number" min="1" max="100" value="1" style="width:70px"></label>
<input id="note" placeholder="Who it's for (only you see this)" style="flex:1;min-width:200px"><button id="make">Make code</button></div>
<div id="newcode"></div>
<h2>Hubs on the test server</h2><div id="hubs"></div>
<h2>Every hub</h2><div class="card"><div class="row" style="margin-bottom:8px"><input id="rq" placeholder="Find a Hub ID or name" style="flex:1;min-width:200px"></div>
<table><thead><tr><th>Hub ID</th><th>Name</th><th>Made</th><th>Lives on</th></tr></thead><tbody id="reg"></tbody></table></div>
<h2>Codes</h2><div class="card"><table><thead><tr><th>Code</th><th>Adds</th><th>Uses left</th><th>For</th><th>Used by</th><th></th></tr></thead><tbody id="codes"></tbody></table></div>
<script>
const H={'x-oikosly-admin':'1','content-type':'application/json'};
const e=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const d=s=>s?new Date(s).toLocaleDateString(undefined,{month:'short',day:'numeric',year:'numeric'}):'';
let HUBS={};
async function api(p,o={}){const r=await fetch(p,{...o,headers:H});const j=await r.json().catch(()=>({}));if(r.status===401){location.reload()}if(!r.ok)throw new Error(j.message||j.error||'Error');return j}
function hubCard(h){const st=h.expires_at==null?'<span class="pill">no expiry</span>':h.expired?'<span class="pill bad">ran out '+d(h.expires_at)+'</span>':'<span class="pill'+(h.days_left<=7?' soon':'')+'">'+h.days_left+' days left · ends '+d(h.expires_at)+'</span>';
return '<div class="card"><div class="row" style="justify-content:space-between"><div><b>'+e(h.name)+'</b> <code>'+e(h.hub_code)+'</code> '+st+'</div><div class="muted">started '+d(h.created_at)+(h.last_seen?' · last used '+d(h.last_seen):'')+'</div></div>'+
'<div style="margin:6px 0">'+(h.people.map(p=>e(p.name)+' <span class="muted">('+(p.organizer?'organizer':p.role)+(p.waiting?', waiting':'')+')</span>').join(' · ')||'<span class="muted">no one</span>')+'</div>'+
'<div class="row"><button class="ghost" data-a="ext30" data-id="'+e(h.id)+'">Add 30 days</button><button class="ghost" data-a="ext90" data-id="'+e(h.id)+'">Add 90 days</button>'+
'<button class="ghost" data-a="dl" data-id="'+e(h.id)+'">Make download link</button><button class="danger" data-a="del" data-id="'+e(h.id)+'">Delete hub</button></div><div id="dl_'+e(h.id)+'"></div></div>'}
let REG=[];const WHERE={test:'Test server',own:'Their own Cloudflare',icloud:'iCloud'};
function drawReg(){const q=(document.getElementById('rq').value||'').trim().toLowerCase();const rows=REG.filter(r=>!q||r.hub_code.toLowerCase().includes(q)||r.name.toLowerCase().includes(q));
document.getElementById('reg').innerHTML=rows.length?rows.map(r=>'<tr><td><code>'+e(r.hub_code)+'</code></td><td>'+e(r.name)+'</td><td>'+d(r.created_at)+'</td><td>'+e(WHERE[r.storage]||r.storage)+'</td></tr>').join(''):'<tr><td colspan="4" class="muted">No hubs yet.</td></tr>'}
document.getElementById('rq').oninput=drawReg;
async function load(){const j=await api('/v1/admin/overview');HUBS={};j.hubs.forEach(h=>HUBS[h.id]=h);REG=j.registry||[];drawReg();
document.getElementById('sub').textContent=j.hubs.length+' hub'+(j.hubs.length===1?'':'s')+' · emails go to '+j.admin_email+(j.email_ready?'':' (email not connected yet)');
document.getElementById('hubs').innerHTML=j.hubs.length?j.hubs.map(hubCard).join(''):'<div class="card muted">No hubs yet.</div>';
document.getElementById('codes').innerHTML=j.codes.length?j.codes.map(c=>'<tr><td><code>'+e(c.code)+'</code></td><td>'+c.days+' days</td><td>'+c.uses_left+'</td><td>'+e(c.note)+'</td><td>'+(c.used_by.map(u=>e(u.hub)+' <span class="muted">('+e(u.kind)+', '+d(u.at)+')</span>').join('<br>')||'<span class="muted">not used</span>')+'</td><td><button class="ghost" data-a="dc" data-code="'+e(c.code)+'">Delete</button></td></tr>').join(''):'<tr><td colspan="6" class="muted">No codes yet.</td></tr>';}
document.getElementById('make').onclick=async()=>{try{const j=await api('/v1/admin/codes',{method:'POST',body:JSON.stringify({days:+document.getElementById('days').value,uses:+document.getElementById('uses').value,note:document.getElementById('note').value})});
document.getElementById('newcode').innerHTML='<div class="card">New code: <code style="font-size:20px">'+e(j.code)+'</code> adds '+j.days+' days, '+j.uses_left+' use'+(j.uses_left>1?'s':'')+'.</div>';document.getElementById('note').value='';load()}catch(x){alert(x.message)}};
document.addEventListener('click',async ev=>{const b=ev.target.closest('button[data-a]');if(!b)return;const a=b.dataset.a,id=b.dataset.id;try{
if(a==='ext30'||a==='ext90'){await api('/v1/admin/hubs/'+id+'/extend',{method:'POST',body:JSON.stringify({days:a==='ext30'?30:90})});load()}
else if(a==='dl'){const j=await api('/v1/admin/hubs/'+id+'/download-link',{method:'POST'});document.getElementById('dl_'+id).innerHTML='<p>Send this link to the family. It works until '+d(j.expires_at)+':<br><span class="copy"><code>'+e(j.url)+'</code></span></p>'}
else if(a==='del'){const h=HUBS[id];const n=prompt('This deletes everything in '+h.name+' for good. Type the hub name to delete it:');if(n===null)return;await api('/v1/admin/hubs/'+id,{method:'DELETE',body:JSON.stringify({confirm_name:n})});load()}
else if(a==='dc'){if(!confirm('Delete code '+b.dataset.code+'? Hubs that already used it keep their time.'))return;await api('/v1/admin/codes/'+encodeURIComponent(b.dataset.code),{method:'DELETE'});load()}
}catch(x){alert(x.message)}});
document.getElementById('out').onclick=async()=>{await fetch('/v1/admin/logout',{method:'POST',headers:H});location.reload()};
load().catch(x=>document.getElementById('sub').textContent=x.message);
</script>`;

async function adminRoutes(env, request, url, path, method) {
  const origin = url.origin;
  if (path === "/admin" && method === "GET") return html(adminShell((await adminFrom(env, request)) ? ADMIN_SIGNED_IN : ADMIN_SIGNED_OUT));
  if (path === "/admin/login" && method === "GET") return adminLoginPage(env, url);
  if (path === "/admin/login" && method === "POST") return adminLogin(env, request);
  // Every admin API call needs this header (other sites can't add it: admin has no CORS), plus the cookie.
  if (request.headers.get("x-oikosly-admin") !== "1") return err(403, "forbidden");
  if (path === "/v1/admin/login-link" && method === "POST") return adminLoginLink(env, request, origin);
  if (path === "/v1/admin/logout" && method === "POST") return adminLogout(env, request);
  if (!(await adminFrom(env, request))) return err(401, "admin_signed_out");
  if (path === "/v1/admin/overview" && method === "GET") return adminOverview(env);
  if (path === "/v1/admin/codes" && method === "POST") return adminCreateCode(env, request);
  let m = path.match(/^\/v1\/admin\/codes\/([\w-]+)$/);
  if (m && method === "DELETE") return adminDeleteCode(env, m[1]);
  m = path.match(/^\/v1\/admin\/hubs\/([\w-]+)\/extend$/);
  if (m && method === "POST") return adminExtend(env, m[1], request);
  m = path.match(/^\/v1\/admin\/hubs\/([\w-]+)\/download-link$/);
  if (m && method === "POST") return adminDownloadLink(env, m[1], origin);
  m = path.match(/^\/v1\/admin\/hubs\/([\w-]+)$/);
  if (m && method === "DELETE") return adminDeleteHub(env, m[1], request);
  return err(404, "not_found");
}

// ---------- router ----------

// While a test hub has run out, only these still work (so the family sees why and can add a code).
const EXPIRED_OK = new Set(["/v1/me", "/api/me", "/v1/household/renew", "/v1/join/status", "/v1/signout", "/api/logout", "/v1/signout/check", "/v1/recovery"]);

export default {
  async fetch(request, env, ctx) {
    if (inICloud(env)) OWN_KIND = "icloud";
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method;
    const hosted = isHosted(env, url);

    if (method === "OPTIONS") {
      if (path.startsWith("/v1/admin")) return new Response(null, { status: 204 });
      return new Response(null, {
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
          "access-control-allow-headers": "content-type, authorization",
          "access-control-max-age": "86400",
        },
      });
    }

    try {
      if (path === "/" || path === "/v1/health") return json({ ok: true, service: "oikosly-api", mode: hosted ? "test" : OWN_KIND });
      await ensureHubCodes(env, hosted);
      await ensureFeeds(env);
      await ensureV3(env, hosted);
      if (hosted && path === "/v1/registry" && method === "POST") return registryAdd(env, request);
      let dm = path.match(/^\/v1\/directory\/([\w-]+)$/);
      if (hosted && dm && method === "GET") return directoryLookup(env, request, dm[1]);
      dm = path.match(/^\/v1\/hubs\/([\w-]+)\/people$/);
      if (dm && method === "GET") return hubPeople(env, request, dm[1], hosted);
      if (path === "/v1/auth/number" && method === "POST") return numberSignIn(env, request, hosted);
      if (path === "/v1/auth/pick" && method === "POST") return authPick(env, request, hosted);
      if (path === "/v1/config" && method === "GET") return config(env, hosted);
      if (path === "/v1/households" && method === "POST") return createHousehold(env, request, hosted);
      if (path === "/v1/join" && method === "POST") return join(env, request, hosted);
      if (path === "/v1/import" && method === "POST") return importHub(env, request, hosted);
      if (path === "/v1/access/start" && method === "GET") return accessStart(env, request, url);
      if (path === "/v1/access/callback" && method === "GET") return accessCallback(env, url);
      if (path === "/v1/access/exchange" && method === "POST") return accessExchange(env, request, hosted);
      if (path === "/v1/apple/nonce" && method === "POST") return appleNonce(env, request);
      if (path === "/v1/auth/apple" && method === "POST") return appleSignIn(env, request, hosted);
      if (path === "/v1/google/nonce" && method === "POST") return googleNonce(env, request);
      if (path === "/v1/auth/google" && method === "POST") return googleSignIn(env, request, hosted);
      if (path === "/v1/passkey/nonce" && method === "POST") return passkeyNonce(env, request);
      if (path === "/v1/auth/passkey" && method === "POST") return passkeySignIn(env, request, hosted);
      let mm = path.match(/^\/v1\/has-household\/([\w-]+)$/);
      if (mm && method === "GET") {
        const r = await env.DB.prepare("SELECT id FROM households WHERE id = ?1").bind(mm[1]).first();
        return json({ ok: !!r });
      }
      if (hosted && (path === "/admin" || path.startsWith("/admin/") || path.startsWith("/v1/admin/"))) return adminRoutes(env, request, url, path, method);
      mm = path.match(/^\/download\/([\w-]+)$/);
      if (hosted && mm && method === "GET") return download(env, mm[1]);

      const me = await whoami(env, request, hosted);
      if (me && inICloud(env)) await noteIcloudUser(env, request, me);
      const signedOut = async () => {
        const to = await movedTo(env, request);
        if (to) return err(410, "hub_moved", { moved_to: to, message: "Your hub has moved." });
        return err(401, "signed_out");
      };

      if (path === "/v1/me" || path === "/api/me") {
        if (!me) return signedOut();
        // A hub on its own server that couldn't reach the registry when it was made tries again.
        if (!hosted && !me.registered && ctx) ctx.waitUntil(reportHub(env, me.household.id, url.origin));
        if (path === "/api/me") return apiMe(env, me);
        const st = await adminState(env, me);
        return json({
          member: me.member,
          household: me.household,
          methods_available: availableMethods(env).filter((x) => !(inICloud(env) && (x === "email" || x === "cloudflare_access"))),
          device: { kind: me.kind },
          admin: st.admin,
          admin_reason: st.admin ? null : st.reason,
          sign_ins: st.ways ? st.ways.accounts : (await waysIn(env, me.member.id)).accounts,
          has_recovery: st.ways ? st.ways.recovery : await hasRecovery(env, me.member.id),
        });
      }
      if (path === "/v1/signout" || path === "/api/logout") {
        if (me) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1").bind(me.tokenHash).run();
        return json({ ok: true });
      }
      if (!me) return signedOut();

      if (me.household.expired && !EXPIRED_OK.has(path)) {
        return err(402, "hub_expired", { message: "This hub's time on the test server has run out.", household: me.household, is_owner: me.member.is_owner });
      }

      if (path === "/v1/join/status") return json({ status: me.member.status, member: me.member, household: me.household });
      if (path === "/v1/signout/check" && method === "GET") return signoutCheck(env, me);
      if (path === "/v1/access/ticket" && method === "POST") return accessTicket(env, me);
      if (path === "/v1/access" && method === "GET") return accessStatus(env, me);
      if (path === "/v1/access" && method === "DELETE") return accessUnlink(env, me);
      if (path === "/v1/apple" && method === "GET") return appleStatus(env, me);
      if (path === "/v1/apple" && method === "POST") return appleLink(env, me, request);
      if (path === "/v1/apple" && method === "DELETE") return appleUnlink(env, me);
      if (path === "/v1/google" && method === "GET") return googleStatus(env, me);
      if (path === "/v1/google" && method === "POST") return googleLink(env, me, request);
      if (path === "/v1/google" && method === "DELETE") return googleUnlink(env, me);
      if (path === "/v1/passkey/options" && method === "POST") return passkeyOptions(env, me);
      if (path === "/v1/passkeys" && method === "GET") return passkeyList(env, me);
      if (path === "/v1/passkeys" && method === "POST") return passkeyAdd(env, me, request);
      mm = path.match(/^\/v1\/passkeys\/([\w-]+)$/);
      if (mm && method === "DELETE") return passkeyRemove(env, me, mm[1]);
      if (path === "/v1/recovery" && method === "POST") {
        if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });
        return notOnTv(me) || makeRecovery(env, me);
      }

      // Everything below needs a member who has been let in.
      if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });

      if (inICloud(env) && path === "/v1/icloud/revoke" && method === "GET") return icloudRevokeList(env);
      if (path === "/v1/invites" && method === "POST") return createInvite(env, me, request);
      if (path === "/v1/kids" && method === "POST") return addKid(env, me, request);
      if (path === "/v1/me/number-off" && method === "POST") return kidNumberOff(env, me);
      if (path === "/v1/tv/code" && method === "POST") return tvCode(env, me, request);
      if (path === "/v1/alerts" && method === "GET") return listAlerts(env, me, url);
      if (path === "/v1/devices" && method === "GET") return listDevices(env, me);
      mm = path.match(/^\/v1\/devices\/([\w-]+)$/);
      if (mm && method === "DELETE") return removeDevice(env, me, mm[1]);
      mm = path.match(/^\/v1\/members\/([\w-]+)\/(number|unlock|keep|restore)$/);
      if (mm && method === "POST") {
        if (mm[2] === "number") return newKidNumber(env, me, mm[1], request);
        if (mm[2] === "unlock") return unlockKid(env, me, mm[1]);
        if (mm[2] === "keep") return keepMember(env, me, mm[1]);
        return restoreMember(env, me, mm[1]);
      }
      if (path === "/v1/household/renew" && method === "POST") return renew(env, me, request, hosted);
      if (path === "/v1/household" && (method === "PATCH" || method === "PUT")) return updateHousehold(env, me, request, hosted);
      if (path === "/v1/export" && method === "GET") {
        const no = await needAdmin(env, me);
        if (no) return no;
        return json(await exportHub(env, me.household.id, true));
      }
      if (path === "/v1/household/moved" && method === "POST") return markMoved(env, me, request);
      if (path === "/v1/members" && method === "GET") return listMembers(env, me);
      mm = path.match(/^\/v1\/members\/([\w-]+)$/);
      if (mm && (method === "PATCH" || method === "PUT")) return updateMember(env, me, mm[1], request);
      if (mm && method === "DELETE") return removeMember(env, me, mm[1]);
      if (path === "/v1/codes" && method === "POST") return createCode(env, me, request);
      if (path === "/v1/codes" && method === "GET") return listCodes(env, me);
      mm = path.match(/^\/v1\/codes\/([\w-]+)$/);
      if (mm && method === "DELETE") return deleteCode(env, me, mm[1]);
      if (path === "/v1/requests" && method === "GET") return listRequests(env, me);
      mm = path.match(/^\/v1\/requests\/([\w-]+)$/);
      if (mm && method === "POST") return decide(env, me, mm[1], request);

      mm = path.match(/^\/api\/events(?:\/([\w-]+))?$/);
      if (mm) return events(env, me, request, url, mm[1], ctx);
      mm = path.match(/^\/v1\/calendars(?:\/([\w-]+))?(?:\/(refresh))?$/);
      if (mm) return calendars(env, me, request, mm[1], mm[2], ctx);
      mm = path.match(/^\/api\/tasks(?:\/([\w-]+))?$/);
      if (mm) return tasks(env, me, request, mm[1]);
      if (path === "/api/meals") return meals(env, me, request, url);
      if (path === "/api/photos") return json({ photos: [] });
      if (path === "/api/wplan") return json({});
      if (path.startsWith("/api/")) return json({ soon: true });

      return err(404, "not_found");
    } catch (e) {
      return err(500, "server_error");
    }
  },

  async scheduled(event, env, ctx) {
    // Parents whose 3 days are up are removed (and the other parents alerted) even if nobody opens the hub.
    try {
      await ensureV3(env, env.SERVER_MODE !== "private");
      const due = (await env.DB.prepare("SELECT DISTINCT household_id FROM members WHERE remove_at IS NOT NULL AND remove_at <= datetime('now') AND status != 'removed'").all()).results;
      for (const r of due) await finishDueRemovals(env, r.household_id);
    } catch {}
    // Only the test server has hubs that run out.
    if (env.SERVER_MODE === "private" || !env.SEND) return;
    ctx.waitUntil(expiryCheck(env, env.PUBLIC_ORIGIN || "https://api.oikosly.com"));
  },
};
