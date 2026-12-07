#!/usr/bin/env node
// Oikosly: let parents sign in to your own hub with Cloudflare Access.
//
// Run it from this folder, after setup.mjs, with:   node access.mjs
//
// Cloudflare Access is part of Cloudflare Zero Trust, free for up to 50 people. Once this is done, a parent
// can sign in to your hub on a new device with a code Cloudflare emails them, or with a passkey
// (Face ID, Touch ID, or a security key), instead of needing a join code from another parent.
//
// Before you run it:
//   1. Turn on Zero Trust in your Cloudflare account: open https://one.dash.cloudflare.com, pick a team name
//      (for example your family name), and choose the Free plan. Follow Cloudflare's own prompts there.
//   2. Make an API token at https://dash.cloudflare.com/profile/api-tokens > Create Token > Custom token,
//      for your account, with these permissions:
//        Account > Access: Apps and Policies > Edit
//        Account > Access: Organizations, Identity Providers, and Groups > Edit
//      This script asks for it, uses it, and doesn't save it. You can delete the token afterwards.
//
// What it does. It is safe to run again (for example to change who may sign in).
//   1. Finds your Zero Trust team.
//   2. Turns on two ways to sign in: a one-time code by email, and passkeys.
//   3. Makes a rule that only the email addresses you list can sign in.
//   4. Makes an "Oikosly hub sign-in" app in Access that sends people back to your hub.
//   5. Gives your hub server the app's ID and secret (as Worker secrets).
//
// Nothing here talks to Oikosly. Everything lives in your own Cloudflare account.

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, rmSync, mkdtempSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";

const here = dirname(fileURLToPath(import.meta.url));
process.chdir(here);
const SAVED = join(here, ".oikosly-setup.txt");
const isWin = process.platform === "win32";
const APP_NAME = "Oikosly hub sign-in";
const POLICY_NAME = "Oikosly family";
const CF = "https://api.cloudflare.com/client/v4";

const say = (s = "") => console.log(s);
const step = (n, s) => say(`\n\x1b[1m${n}. ${s}\x1b[0m`);
const fail = (s) => {
  console.error(`\n\x1b[31mStopped:\x1b[0m ${s}\nNothing is lost. Fix that, then run this again: node access.mjs`);
  process.exit(1);
};

function ask(question, { hidden = false } = {}) {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (hidden) {
      rl._writeToOutput = (s) => {
        if (s.includes(question)) rl.output.write(s);
        else if (s.includes("\n") || s.includes("\r")) rl.output.write("\n");
      };
    }
    rl.question(question, (a) => {
      rl.close();
      resolve(a.trim());
    });
  });
}

let TOKEN = "";
async function api(method, path, body) {
  const r = await fetch(CF + path, {
    method,
    headers: { authorization: "Bearer " + TOKEN, "content-type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  let j = {};
  try {
    j = await r.json();
  } catch {}
  if (!r.ok || j.success === false) {
    const msg = (j.errors || []).map((e) => e.message).join("; ") || `HTTP ${r.status}`;
    const e = new Error(msg);
    e.status = r.status;
    throw e;
  }
  return j.result;
}

function serverUrl() {
  const arg = process.argv.find((a) => a.startsWith("--url="));
  if (arg) return arg.slice(6).replace(/\/+$/, "");
  if (!existsSync(SAVED)) return "";
  const m = readFileSync(SAVED, "utf8").match(/^\s*Server address:\s*(https:\/\/\S+)/m);
  return m ? m[1].replace(/\/+$/, "") : "";
}

say("\x1b[1mOikosly: sign in to your hub with Cloudflare Access\x1b[0m");
const url = serverUrl();
if (!url) fail("couldn't find your hub's address. Run setup.mjs first, or run: node access.mjs --url=https://your-hub-address");
say(`Your hub: ${url}`);
if (!existsSync(join(here, "node_modules", "wrangler"))) fail("Wrangler isn't installed in this folder. Run setup.mjs first.");

say("\nBefore going on, you need Zero Trust turned on (free plan) and an API token. The top of this file says how.");
TOKEN = await ask("Paste your API token (it won't show): ", { hidden: true });
if (!TOKEN) fail("no API token was given.");

step(1, "Finding your Zero Trust team");
let accounts;
try {
  accounts = await api("GET", "/accounts?per_page=50");
} catch (e) {
  fail(`Cloudflare didn't accept that token (${e.message}).`);
}
if (!accounts.length) fail("that token can't see any Cloudflare account.");
let account = accounts[0];
if (accounts.length > 1) {
  accounts.forEach((a, i) => say(`  ${i + 1}. ${a.name}`));
  const n = Number(await ask("Which account has your hub? Type its number: "));
  account = accounts[n - 1] || fail("that isn't one of the numbers.");
}
const A = `/accounts/${account.id}/access`;
let org;
try {
  org = await api("GET", `${A}/organizations`);
} catch (e) {
  fail(`Zero Trust doesn't look turned on in "${account.name}" yet (${e.message}). Open https://one.dash.cloudflare.com, pick a team name and the Free plan, then run this again.`);
}
const team = String(org.auth_domain || "").toLowerCase();
if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(team)) fail(`your Zero Trust team address (${team || "none"}) isn't a cloudflareaccess.com address.`);
say(`Found ${team}.`);

step(2, "Turning on email codes and passkeys");
const idps = await api("GET", `${A}/identity_providers`);
let otp = idps.find((p) => p.type === "onetimepin");
if (!otp) otp = await api("POST", `${A}/identity_providers`, { name: "Email code", type: "onetimepin", config: {} });
say("Email codes: on.");
let pk = idps.find((p) => p.type === "passkeys");
if (!pk) {
  try {
    pk = await api("POST", `${A}/identity_providers`, { name: "Passkeys", type: "passkeys", config: { login_page_auto_prompt: false } });
  } catch (e) {
    say(`Passkeys couldn't be turned on (${e.message}). Email codes still work, and you can add Passkeys later in Zero Trust > Integrations > Identity providers.`);
  }
}
if (pk) say("Passkeys: on. Each parent adds a passkey on Cloudflare's sign-in page the first time.");

step(3, "Choosing who may sign in");
const policies = await api("GET", `${A}/policies?per_page=100`);
let policy = policies.find((p) => p.name === POLICY_NAME);
const had = policy ? (policy.include || []).map((r) => r.email?.email).filter(Boolean) : [];
if (had.length) say(`Right now: ${had.join(", ")}`);
let list = await ask(`Type the email addresses of the parents who may sign in, separated by commas${had.length ? " (or press Enter to keep these)" : ""}: `);
const emails = (list ? list.split(/[,\s]+/) : had).map((e) => e.trim().toLowerCase()).filter((e) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e));
if (!emails.length) fail("no email addresses were given.");
const rule = { name: POLICY_NAME, decision: "allow", include: emails.map((email) => ({ email: { email } })), session_duration: "24h" };
policy = policy ? await api("PUT", `${A}/policies/${policy.id}`, rule) : await api("POST", `${A}/policies`, rule);
say(`Only these can sign in: ${emails.join(", ")}`);

step(4, `Making the "${APP_NAME}" app`);
const apps = await api("GET", `${A}/apps?per_page=100`);
for (const old of apps.filter((a) => a.name === APP_NAME)) {
  await api("DELETE", `${A}/apps/${old.id}`);
  say("Replaced the one made last time.");
}
const app = await api("POST", `${A}/apps`, {
  name: APP_NAME,
  type: "saas",
  app_launcher_visible: false,
  allowed_idps: [otp.id, ...(pk ? [pk.id] : [])],
  auto_redirect_to_identity: false,
  policies: [policy.id],
  saas_app: {
    auth_type: "oidc",
    redirect_uris: [url + "/v1/access/callback"],
    grant_type: ["authorization_code"],
    scopes: ["openid", "email", "profile"],
  },
});
const clientId = app?.saas_app?.client_id;
const clientSecret = app?.saas_app?.client_secret;
if (!clientId || !clientSecret) fail("Cloudflare made the app but didn't return its ID and secret. Run this again.");
say("Made.");

step(5, "Giving your hub server the app's ID and secret");
const tmp = mkdtempSync(join(tmpdir(), "oikosly-"));
const file = join(tmp, "access.json");
writeFileSync(file, JSON.stringify({ ACCESS_TEAM: team, ACCESS_CLIENT_ID: clientId, ACCESS_CLIENT_SECRET: clientSecret }));
try { chmodSync(file, 0o600); } catch {}
const r = spawnSync(isWin ? "npx.cmd" : "npx", ["--yes", "wrangler", "secret", "bulk", file], { stdio: "inherit", shell: isWin });
rmSync(tmp, { recursive: true, force: true });
if (r.status !== 0) fail("Wrangler couldn't save the secrets. If it says you're signed out, run setup.mjs again first.");

let on = false;
for (let i = 0; i < 10 && !on; i++) {
  try {
    const j = await (await fetch(url + "/v1/config")).json();
    on = (j.methods || []).includes("cloudflare_access");
  } catch {}
  if (!on) await new Promise((res) => setTimeout(res, 3000));
}
say(on ? "Your hub now offers Cloudflare Access sign-in." : "Saved. Your hub may take a minute to start offering it.");

say("\n\x1b[1mDone. Next, in the Oikosly app on each parent's iPhone or iPad:\x1b[0m");
say("  More > Family and sign-in > Link my Cloudflare Access sign-in, then sign in once with your email code or passkey.");
say("After that, on a new device tap \"Our hub runs on our own server\", type the server address and choose");
say("\"Parents: sign in with Cloudflare Access\" instead of typing a join code.");
say("You can delete the API token now. To change who may sign in, run this again with a new token.");
