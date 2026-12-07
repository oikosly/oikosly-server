#!/usr/bin/env node
// Oikosly: set up your family's own hub server on your own free Cloudflare account.
//
// Run it from this folder with:   node setup.mjs
// (The one-line installers at https://oikosly.com/own download this folder and run it for you.)
//
// What it does, in order. It is safe to run again; it reuses what it already made.
//   1. Installs Cloudflare's command-line tool (Wrangler) into this folder.
//   2. Signs you in to Cloudflare in your browser (make a free account there if you don't have one).
//   3. Makes a free D1 database called "oikosly-hub" in your account, and sets up its tables.
//   4. Makes a setup key: a long password only you know, which the app asks for once.
//   5. Puts the server live as a free Worker called "oikosly-hub" on your own workers.dev address.
//   6. Shows your server address and setup key to type into the Oikosly app, and saves them in
//      .oikosly-setup.txt in this folder.
//
// Nothing here talks to Oikosly. Your hub lives only in your Cloudflare account.

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, rmSync, mkdtempSync, chmodSync } from "node:fs";
import { randomInt } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
process.chdir(here);

const DB_NAME = "oikosly-hub";
const SAVED = join(here, ".oikosly-setup.txt");
const CONFIG = join(here, "wrangler.jsonc");
const isWin = process.platform === "win32";

const say = (s = "") => console.log(s);
const step = (n, s) => say(`\n\x1b[1m${n}. ${s}\x1b[0m`);
const fail = (s) => {
  console.error(`\n\x1b[31mSetup stopped:\x1b[0m ${s}\nNothing is lost. Fix that, then run this again: node setup.mjs`);
  process.exit(1);
};

function sh(cmd, args, { capture = false, env = {} } = {}) {
  const r = spawnSync(cmd, args, {
    stdio: capture ? ["inherit", "pipe", "pipe"] : "inherit",
    encoding: "utf8",
    shell: isWin,
    env: { ...process.env, ...env },
  });
  if (r.error) fail(`couldn't run ${cmd}: ${r.error.message}`);
  return { ok: r.status === 0, out: (r.stdout || "") + (r.stderr || "") };
}
const wrangler = (args, opts) => sh(isWin ? "npx.cmd" : "npx", ["--yes", "wrangler", ...args], opts);

function readSaved() {
  if (!existsSync(SAVED)) return {};
  const out = {};
  for (const line of readFileSync(SAVED, "utf8").split("\n")) {
    const m = line.match(/^\s*(Server address|Setup key):\s*(\S+)/);
    if (m) out[m[1] === "Setup key" ? "key" : "url"] = m[2];
  }
  return out;
}

function newKey() {
  const A = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const group = () => Array.from({ length: 4 }, () => A[randomInt(A.length)]).join("");
  return [group(), group(), group(), group(), group()].join("-");
}

say("\x1b[1mOikosly: your family's own hub server\x1b[0m");
say("This sets up a free server in your own Cloudflare account. It takes about five minutes.");

const major = Number(process.versions.node.split(".")[0]);
if (major < 18) fail(`this needs Node.js 18 or newer (you have ${process.versions.node}). Get the LTS version at https://nodejs.org`);

step(1, "Installing Cloudflare's tool (Wrangler)");
if (!existsSync(join(here, "node_modules", "wrangler"))) {
  const npm = sh(isWin ? "npm.cmd" : "npm", ["install", "--no-audit", "--no-fund"]);
  if (!npm.ok) fail("npm couldn't install Wrangler. Check your internet connection.");
} else say("Already installed.");

step(2, "Signing in to Cloudflare");
let who = wrangler(["whoami"], { capture: true });
if (!who.ok || /not authenticated/i.test(who.out)) {
  say("Your browser will open. Sign in to Cloudflare (or make a free account), then choose Allow.");
  if (!wrangler(["login"]).ok) fail("the Cloudflare sign-in didn't finish.");
  who = wrangler(["whoami"], { capture: true });
  if (!who.ok || /not authenticated/i.test(who.out)) fail("Cloudflare still says you're signed out.");
}
say("Signed in.");

step(3, `Making your database (${DB_NAME})`);
const findDb = () => {
  const r = wrangler(["d1", "list", "--json"], { capture: true });
  if (!r.ok) return null;
  try {
    const start = r.out.indexOf("[");
    const list = JSON.parse(r.out.slice(start, r.out.lastIndexOf("]") + 1));
    return list.find((d) => d.name === DB_NAME)?.uuid || null;
  } catch {
    return null;
  }
};
let dbId = findDb();
if (dbId) say("Found the one you made before.");
else {
  if (!wrangler(["d1", "create", DB_NAME]).ok) fail("Cloudflare couldn't make the database.");
  dbId = findDb();
  if (!dbId) fail("the database was made, but Cloudflare didn't list it yet. Wait a minute and run this again.");
}
let cfg = readFileSync(CONFIG, "utf8");
if (/"database_id"\s*:/.test(cfg)) cfg = cfg.replace(/"database_id"\s*:\s*"[^"]*"/, `"database_id": "${dbId}"`);
else cfg = cfg.replace(/("database_name"\s*:\s*"oikosly-hub",)/, `$1\n      "database_id": "${dbId}",`);
writeFileSync(CONFIG, cfg);
say("Setting up its tables. If it asks \"Ok to proceed?\", answer yes.");
if (!wrangler(["d1", "migrations", "apply", "DB", "--remote"]).ok) fail("the database tables couldn't be set up.");

step(4, "Making your setup key");
const saved = readSaved();
const key = saved.key || newKey();
say(saved.key ? "Using the setup key from last time." : "Made a new one.");

step(5, "Putting your server live");
say("If Cloudflare asks you to pick a workers.dev name, choose any name you like (for example your family name).");
const tmp = mkdtempSync(join(tmpdir(), "oikosly-"));
const secrets = join(tmp, "secrets.json");
const outFile = join(tmp, "out.ndjson");
writeFileSync(secrets, JSON.stringify({ SETUP_KEY: key }));
try { chmodSync(secrets, 0o600); } catch {}
const dep = wrangler(["deploy", "--secrets-file", secrets], { env: { WRANGLER_OUTPUT_FILE_PATH: outFile } });
let url = "";
try {
  for (const line of readFileSync(outFile, "utf8").split("\n")) {
    if (!line.trim()) continue;
    const o = JSON.parse(line);
    if (o.type === "deploy") url = (o.targets || []).find((t) => /^https:\/\//.test(t)) || url;
  }
} catch {}
rmSync(tmp, { recursive: true, force: true });
if (!dep.ok) fail("Cloudflare didn't put the server live.");
if (!url) url = saved.url || "";

step(6, "Checking it works");
let ready = false;
if (url) {
  for (let i = 0; i < 10 && !ready; i++) {
    try {
      const r = await fetch(url + "/v1/config");
      const j = await r.json();
      ready = j.service === "oikosly" && j.mode === "own" && j.ready === true;
    } catch {}
    if (!ready) await new Promise((r) => setTimeout(r, 3000));
  }
}
if (!url) say("The server is live, but Wrangler didn't show its address. Find it in Cloudflare under Workers & Pages > oikosly-hub.");
else if (!ready) say("The server is live, but didn't answer yet. New workers.dev addresses can take a few minutes to start.");
else say("It answers.");

writeFileSync(
  SAVED,
  `Oikosly hub server (made ${new Date().toISOString().slice(0, 10)})\n` +
    `Server address: ${url || "(see Cloudflare > Workers & Pages > oikosly-hub)"}\n` +
    `Setup key: ${key}\n\n` +
    `Keep the setup key private. You need it once, to create your hub in the app, or to move a hub here.\n`
);
try { chmodSync(SAVED, 0o600); } catch {}

say("\n\x1b[1mDone. In the Oikosly app, choose \"Your own Cloudflare\" and type:\x1b[0m");
say(`  Server address:  ${url || "(see Cloudflare > Workers & Pages > oikosly-hub)"}`);
say(`  Setup key:       ${key}`);
say(`\nThese are saved in ${SAVED} too. Keep the setup key private.`);
say("Everyone else in your family joins in the app with a code a parent makes. They don't need the setup key.");
