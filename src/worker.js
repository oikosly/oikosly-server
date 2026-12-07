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
//   POST /v1/registry                    api.oikosly.com only: a hub adds its Hub ID, name and date made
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
    env.DB.prepare("DELETE FROM access_flows WHERE created_at < ?1").bind(now - ACCESS_TTL),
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
async function flowTake(env, kind, key) {
  if (!key) return null;
  await ensureAccess(env);
  const row = await env.DB.prepare("DELETE FROM access_flows WHERE key_hash = ?1 AND kind = ?2 RETURNING member_id, nonce, created_at")
    .bind(await sha(kind + ":" + key), kind)
    .first();
  if (!row || row.created_at < Math.floor(Date.now() / 1000) - ACCESS_TTL) return null;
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
    const m = await env.DB.prepare("SELECT id FROM members WHERE id = ?1 AND status = 'active' AND role = 'parent'").bind(st.member_id).first();
    if (!m) return toApp({ error: "expired" });
    const taken = await env.DB.prepare("SELECT member_id FROM identities WHERE provider = 'cloudflare_access' AND subject = ?1").bind(email).first();
    if (taken && taken.member_id !== m.id) return toApp({ error: "email_in_use" });
    await env.DB.batch([
      env.DB.prepare("DELETE FROM identities WHERE provider = 'cloudflare_access' AND member_id = ?1").bind(m.id),
      env.DB.prepare("INSERT INTO identities(id, member_id, provider, subject, email) VALUES (?1, ?2, 'cloudflare_access', ?3, ?3)").bind(id("id"), m.id, email),
    ]);
    return toApp({ linked: "1" });
  }

  const row = await env.DB.prepare(
    "SELECT m.id FROM identities i JOIN members m ON m.id = i.member_id WHERE i.provider = 'cloudflare_access' AND i.subject = ?1 AND m.status = 'active'"
  )
    .bind(email)
    .first();
  if (!row) return toApp({ error: "not_linked" });
  const pickup = newToken();
  await flowPut(env, "pickup", pickup, row.id);
  return toApp({ code: pickup });
}

// POST /v1/access/exchange {code}: the app swaps the one-time code for a session on this device.
async function accessExchange(env, request, hosted) {
  const b = await body(request);
  const f = await flowTake(env, "pickup", String(b.code || ""));
  const m = f ? await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND status = 'active'").bind(f.member_id).first() : null;
  const hh = m ? await loadHousehold(env, m.household_id, hosted) : null;
  if (!hh) return err(404, "code_not_found", { message: "That sign-in took too long. Try again." });
  const token = await startSession(env, m.id, request);
  return json({ ok: true, token, pending: false, linked: true, member: memberOut(m), household: hh });
}

// POST /v1/access/ticket: a parent gets a one-time ticket to add Access sign-in for themselves.
async function accessTicket(env, me) {
  if (!accessConf(env)) return err(404, "not_set_up", { message: "Cloudflare Access isn't set up on this hub's server yet." });
  if (me.member.role !== "parent") return err(403, "parents_only", { message: "Only parents can sign in with Cloudflare Access." });
  const ticket = newToken();
  await flowPut(env, "ticket", ticket, me.member.id);
  return json({ ok: true, ticket });
}

async function accessStatus(env, me) {
  const r = await env.DB.prepare("SELECT email FROM identities WHERE provider = 'cloudflare_access' AND member_id = ?1").bind(me.member.id).first();
  return json({ available: !!accessConf(env), email: r ? r.email : null });
}

async function accessUnlink(env, me) {
  await env.DB.prepare("DELETE FROM identities WHERE provider = 'cloudflare_access' AND member_id = ?1").bind(me.member.id).run();
  return json({ ok: true });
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
async function reportHub(env, hid) {
  const code = await hubCodeFor(env, hid);
  const h = await env.DB.prepare("SELECT name, created_at FROM households WHERE id = ?1").bind(hid).first();
  if (!code || !h) return false;
  try {
    const r = await fetch(REGISTRY_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ hub_code: code, name: h.name, created_at: isoOut(h.created_at), storage: "own" }),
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
  await env.DB.prepare(
    `INSERT INTO hub_registry(hub_code, name, created_at, storage) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(hub_code) DO UPDATE SET name = excluded.name, storage = excluded.storage, last_seen = datetime('now')`
  )
    .bind(code, name, created, storage)
    .run();
  return json({ ok: true });
}

async function startSession(env, memberId, request) {
  const token = newToken();
  await env.DB.prepare("INSERT INTO sessions(token_hash, member_id, device, last_seen) VALUES (?1, ?2, ?3, datetime('now'))")
    .bind(await sha(token), memberId, deviceFrom(request))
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
    server: hosted ? "test" : "own",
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
    `SELECT m.id, m.household_id, m.name, m.role, m.is_owner, m.status, m.color,
            hh.name AS hh_name, hh.tz AS hh_tz, hh.allowed_methods AS hh_methods, hh.expires_at AS hh_expires,
            hh.hub_code AS hh_code, hh.registered AS hh_registered
       FROM sessions s JOIN members m ON m.id = s.member_id JOIN households hh ON hh.id = m.household_id
      WHERE s.token_hash = ?1`
  )
    .bind(h)
    .first();
  if (!row || row.status === "removed") return null;
  await env.DB.prepare("UPDATE sessions SET last_seen = datetime('now') WHERE token_hash = ?1").bind(h).run();
  return {
    tokenHash: h,
    member: { id: row.id, name: row.name, role: row.role, is_owner: !!row.is_owner, status: row.status, color: row.color || "" },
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
  if (env.GOOGLE_CLIENT_ID) m.push("google");
  if (env.MICROSOFT_CLIENT_ID) m.push("microsoft");
  if (env.APPLE_SERVICES_ID) m.push("apple");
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

// ---------- setup routes ----------

async function config(env, hosted) {
  const out = { ok: true, service: "oikosly", mode: hosted ? "test" : "own", methods: availableMethods(env), version: 2 };
  if (hosted) {
    out.needs = "server_code";
  } else {
    out.needs = "setup_key";
    out.has_hub = (await householdCount(env)) > 0;
    out.ready = !!env.SETUP_KEY;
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

  let sc = null;
  if (hosted) {
    if (!cleanCode(b.server_code)) return err(403, "server_code_needed", { message: "The test server needs a code from Oikosly." });
    sc = await findServerCode(env, b.server_code);
    if (!sc) return err(403, "server_code_not_found", { message: "That test server code didn't work. Check it, or ask for a new one." });
  } else {
    if (!env.SETUP_KEY) return err(503, "setup_key_missing", { message: "This server isn't finished. Run the Oikosly setup again." });
    if (!(await sameSecret(b.setup_key, env.SETUP_KEY))) return err(403, "setup_key_wrong", { message: "That setup key doesn't match this server." });
    if ((await householdCount(env)) > 0) return err(409, "hub_exists", { message: "This server already has a hub. Join it with a code from a parent." });
  }

  const tz = String(b.tz || "").slice(0, 60);
  const hid = id("hh");
  const mid = id("m");
  const expires = sc ? sqlTime(Date.now() + sc.days * DAY_MS) : null;
  const stmts = [
    env.DB.prepare("INSERT INTO households(id, hub_code, name, tz, allowed_methods, expires_at) VALUES (?1, ?5, ?2, ?3, '[\"code\"]', ?4)").bind(hid, hhName, tz, expires, newHubCode()),
    env.DB.prepare("INSERT INTO members(id, household_id, name, role, is_owner, status, color) VALUES (?1, ?2, ?3, 'parent', 1, 'active', ?4)").bind(mid, hid, you, COLORS[0]),
  ];
  if (sc) stmts.push(...useCodeStmts(env, sc, hid, "start"));
  await env.DB.batch(stmts);
  const token = await startSession(env, mid, request);
  const recoveryCode = await newRecoveryCode(env, mid);
  if (hosted) await registerHere(env, hid, "test");
  else await reportHub(env, hid);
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
  if (me.member.role !== "parent") return err(403, "parents_only");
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
    const ok = ["code", "google", "microsoft", "apple", "email", "cloudflare_access"];
    const list = [...new Set((Array.isArray(b.allowed_methods) ? b.allowed_methods : []).filter((x) => ok.includes(x)))];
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
  const parent = me.member.role === "parent";
  const rows = await env.DB.prepare(
    `SELECT id, name, role, is_owner, status, color FROM members
      WHERE household_id = ?1 AND status IN (${parent ? "'active','pending'" : "'active'"}) ORDER BY is_owner DESC, created_at`
  )
    .bind(me.household.id)
    .all();
  return json({ members: rows.results.map(memberOut) });
}

async function updateMember(env, me, memberId, request) {
  if (me.member.role !== "parent") return err(403, "parents_only");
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
    if (m.is_owner && b.role !== "parent") return err(400, "organizer_stays_parent");
    sets.push("role = ?" + (vals.length + 1));
    vals.push(b.role);
  }
  if (b.color !== undefined) {
    const c = String(b.color).replace(/[^0-9a-fA-F]/g, "").slice(0, 6);
    sets.push("color = ?" + (vals.length + 1));
    vals.push(c);
  }
  if (!sets.length) return err(400, "nothing_to_change");
  vals.push(memberId);
  await env.DB.prepare(`UPDATE members SET ${sets.join(", ")} WHERE id = ?${vals.length}`).bind(...vals).run();
  const out = await env.DB.prepare("SELECT * FROM members WHERE id = ?1").bind(memberId).first();
  return json({ ok: true, member: memberOut(out) });
}

async function removeMember(env, me, memberId) {
  if (me.member.role !== "parent") return err(403, "parents_only");
  const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?1 AND household_id = ?2").bind(memberId, me.household.id).first();
  if (!m || m.status === "removed") return err(404, "not_found");
  if (m.is_owner) return err(400, "cannot_remove_organizer");
  await env.DB.batch([
    env.DB.prepare("UPDATE members SET status = 'removed' WHERE id = ?1").bind(memberId),
    env.DB.prepare("DELETE FROM sessions WHERE member_id = ?1").bind(memberId),
    env.DB.prepare("UPDATE join_requests SET status = 'denied', decided_by = ?2, decided_at = datetime('now') WHERE member_id = ?1 AND status = 'pending'").bind(memberId, me.member.id),
  ]);
  return json({ ok: true });
}

async function createCode(env, me, request) {
  if (me.member.role !== "parent") return err(403, "parents_only");
  if (await limited(env, "codes:" + me.household.id, 30, 3600)) return err(429, "too_many");
  const b = await body(request);
  // link_self: a code that signs another device of yours in as you (the same person, not a new member).
  const linkSelf = !!b.link_self;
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
  if (me.member.role !== "parent") return err(403, "parents_only");
  const rows = await env.DB.prepare(
    "SELECT code, role, name, needs_approval, uses_left, expires_at, member_id FROM join_codes WHERE household_id = ?1 AND uses_left > 0 AND expires_at > datetime('now') ORDER BY created_at DESC"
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
      expires_at: r.expires_at + "Z",
    })),
  });
}

async function deleteCode(env, me, code) {
  if (me.member.role !== "parent") return err(403, "parents_only");
  await env.DB.prepare("DELETE FROM join_codes WHERE code = ?1 AND household_id = ?2").bind(cleanCode(code), me.household.id).run();
  return json({ ok: true });
}

async function join(env, request, hosted) {
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "join:" + ip, 10, 600)) return err(429, "too_many", { message: "Too many tries. Wait a few minutes and try again." });
  const b = await body(request);
  const code = cleanCode(b.code);
  if (code.length === 16) return recover(env, request, code, hosted);
  if (code.length !== 6) return err(400, "bad_code", { message: "A join code is 6 letters and numbers. A recovery code is 16." });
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
    const ltoken = await startSession(env, lm.id, request);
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
  const token = await startSession(env, mid, request);
  return json({
    ok: true,
    token,
    pending: status === "pending",
    member: { id: mid, name, role: c.role, is_owner: false, status, color },
    household: hh,
  });
}

async function listRequests(env, me) {
  if (me.member.role !== "parent") return err(403, "parents_only");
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
  if (me.member.role !== "parent") return err(403, "parents_only");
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
};
const COLUMNS = {
  households: ["id", "hub_code", "name", "tz", "allowed_methods", "created_at"],
  members: ["id", "household_id", "name", "role", "is_owner", "status", "created_at", "color"],
  identities: ["id", "member_id", "provider", "subject", "email", "created_at"],
  sessions: ["token_hash", "member_id", "device", "created_at", "last_seen"],
  join_codes: ["code", "household_id", "role", "name", "needs_approval", "uses_left", "created_by", "expires_at", "created_at", "member_id"],
  join_requests: ["id", "household_id", "member_id", "method", "email", "status", "decided_by", "created_at", "decided_at"],
  events: ["id", "household_id", "title", "start_utc", "end_utc", "all_day", "who", "location", "notes", "is_private", "repeat_rule", "created_by", "created_at"],
  tasks: ["id", "household_id", "title", "who", "repeat", "done_day", "streak", "due_day", "created_day"],
  meals: ["household_id", "day", "meal", "text"],
};

// forMove keeps sign-ins (session hashes, sign-in identities) so every device keeps working on the new server.
// Without it (a family's own download), only the family's content is included.
async function exportHub(env, hid, forMove) {
  const hh = await env.DB.prepare(`SELECT ${COLUMNS.households.join(", ")} FROM households WHERE id = ?1`).bind(hid).first();
  if (!hh) return null;
  const out = { format: EXPORT_FORMAT, version: 1, exported_at: new Date().toISOString(), household: hh };
  for (const [t, spec] of Object.entries(HUB_TABLES)) {
    if (!forMove && (t === "sessions" || t === "identities" || t === "join_codes" || t === "join_requests")) continue;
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
    env.DB.prepare("DELETE FROM members WHERE household_id = ?1").bind(hid),
    env.DB.prepare("DELETE FROM households WHERE id = ?1").bind(hid),
  ]);
}

async function importHub(env, request, hosted) {
  if (hosted) return err(400, "not_here", { message: "Hubs can only be moved to your own server or iCloud." });
  const ip = request.headers.get("cf-connecting-ip") || "x";
  if (await limited(env, "import:" + ip, 10, 3600)) return err(429, "too_many");
  const b = await body(request);
  if (!env.SETUP_KEY) return err(503, "setup_key_missing", { message: "This server isn't finished. Run the Oikosly setup again." });
  if (!(await sameSecret(b.setup_key, env.SETUP_KEY))) return err(403, "setup_key_wrong", { message: "That setup key doesn't match this server." });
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
      ins(t, row);
    }
  }
  try {
    for (let i = 0; i < stmts.length; i += 80) await env.DB.batch(stmts.slice(i, i + 80));
  } catch (e) {
    await deleteHubRows(env, hid);
    return err(400, "import_failed", { message: "The hub couldn't be moved in. Nothing was changed on the old server." });
  }
  await reportHub(env, hid);
  return json({ ok: true, household: await loadHousehold(env, hid, false), members: memberIds.size });
}

async function markMoved(env, me, request) {
  if (!me.member.is_owner) return err(403, "organizer_only", { message: "Only the person who set up the hub can move it." });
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

async function events(env, me, request, url, rest) {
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
    return json({ events: rows.results.map(eventOut) });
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
      if (path === "/" || path === "/v1/health") return json({ ok: true, service: "oikosly-api", mode: hosted ? "test" : "own" });
      await ensureHubCodes(env, hosted);
      if (hosted && path === "/v1/registry" && method === "POST") return registryAdd(env, request);
      if (path === "/v1/config" && method === "GET") return config(env, hosted);
      if (path === "/v1/households" && method === "POST") return createHousehold(env, request, hosted);
      if (path === "/v1/join" && method === "POST") return join(env, request, hosted);
      if (path === "/v1/import" && method === "POST") return importHub(env, request, hosted);
      if (path === "/v1/access/start" && method === "GET") return accessStart(env, request, url);
      if (path === "/v1/access/callback" && method === "GET") return accessCallback(env, url);
      if (path === "/v1/access/exchange" && method === "POST") return accessExchange(env, request, hosted);
      let mm = path.match(/^\/v1\/has-household\/([\w-]+)$/);
      if (mm && method === "GET") {
        const r = await env.DB.prepare("SELECT id FROM households WHERE id = ?1").bind(mm[1]).first();
        return json({ ok: !!r });
      }
      if (hosted && (path === "/admin" || path.startsWith("/admin/") || path.startsWith("/v1/admin/"))) return adminRoutes(env, request, url, path, method);
      mm = path.match(/^\/download\/([\w-]+)$/);
      if (hosted && mm && method === "GET") return download(env, mm[1]);

      const me = await whoami(env, request, hosted);
      const signedOut = async () => {
        const to = await movedTo(env, request);
        if (to) return err(410, "hub_moved", { moved_to: to, message: "Your hub has moved." });
        return err(401, "signed_out");
      };

      if (path === "/v1/me" || path === "/api/me") {
        if (!me) return signedOut();
        // A hub on its own server that couldn't reach the registry when it was made tries again.
        if (!hosted && !me.registered && ctx) ctx.waitUntil(reportHub(env, me.household.id));
        return path === "/api/me" ? apiMe(env, me) : json({ member: me.member, household: me.household, methods_available: availableMethods(env) });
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
      if (path === "/v1/recovery" && method === "POST") {
        if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });
        return makeRecovery(env, me);
      }

      // Everything below needs a member who has been let in.
      if (me.member.status !== "active") return err(403, "waiting_for_approval", { pending: true });

      if (path === "/v1/household/renew" && method === "POST") return renew(env, me, request, hosted);
      if (path === "/v1/household" && (method === "PATCH" || method === "PUT")) return updateHousehold(env, me, request, hosted);
      if (path === "/v1/export" && method === "GET") {
        if (!me.member.is_owner) return err(403, "organizer_only", { message: "Only the person who set up the hub can move it." });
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
      if (mm) return events(env, me, request, url, mm[1]);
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
    // Only the test server has hubs that run out.
    if (env.SERVER_MODE === "private" || !env.SEND) return;
    ctx.waitUntil(expiryCheck(env, env.PUBLIC_ORIGIN || "https://api.oikosly.com"));
  },
};
