# Oikosly hub server

This is the server for [Oikosly](https://oikosly.com), a private family hub for your household's
calendar, chores, meals and more, on Apple TV, iPad and iPhone.

Run it on your own free Cloudflare account and your family's hub lives only there: Oikosly never
receives it. It uses Cloudflare Workers and a D1 database, both on Cloudflare's free plan.

Each hub gets a short Hub ID like `OIK-7K3P-Q9XD` when it's made, and keeps it if it moves. So Oikosly can
help you if you ever need it, your server tells Oikosly's hub list three things only: the Hub ID, the hub's
name and the date it was made. No people, events or anything else.

Step-by-step guide: **[oikosly.com/own](https://oikosly.com/own)**

## Three ways to set it up

### 1. One click (needs a free GitHub account)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/oikosly/oikosly-server)

Cloudflare copies this project into your GitHub account, makes the database and puts the server live.
When it asks for **SETUP_KEY**, make up a long password (at least 16 letters and numbers) and write it
down. Leave **SERVER_MODE** as `private`. When it's done, your server address is shown on the Worker's
page, ending in `workers.dev`.

### 2. A setup script (Mac, Windows or Linux)

You need [Node.js](https://nodejs.org) (the LTS version) first.

Mac or Linux, in Terminal:

```sh
curl -fsSL https://oikosly.com/own/setup.sh | bash
```

Windows, in PowerShell:

```powershell
irm https://oikosly.com/own/setup.ps1 | iex
```

The script downloads this project into an `oikosly-hub` folder, opens your browser so you can sign in
to Cloudflare, and prints your **server address** and **setup key** at the end. Prefer to look first?
Download this project, read `setup.mjs`, and run `node setup.mjs` in its folder.

### 3. Ask your AI assistant

Copy the prompt in [AI-PROMPT.md](AI-PROMPT.md) into an AI assistant that can run commands on your computer.

## Connect the app

In the Oikosly app, choose **Your own Cloudflare** and type your server address and setup key. That
makes you the hub's first parent. Everyone else joins with a code a parent makes in the app; they never
need the setup key.

Already have a hub on the Oikosly test server? In the app, open **More > Family and sign-in** and choose
**Move to your own Cloudflare**. Everything moves over, and every device in your family follows.

## Parents: sign in with Cloudflare Access (optional)

Instead of asking for a join code each time a parent gets a new phone or iPad, parents can sign in with
[Cloudflare Access](https://www.cloudflare.com/zero-trust/products/access/) (an email code or a passkey).
Cloudflare Zero Trust is free for up to 50 people, but turning it on in your Cloudflare account is your step:
open [one.dash.cloudflare.com](https://one.dash.cloudflare.com), pick a team name and choose the Free plan.

Then make an API token at [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens)
with **Access: Apps and Policies Write** and **Access: Organizations, Identity Providers, and Groups Write**,
and run:

```
node access.mjs
```

It asks for the token (it isn't saved) and the parents' email addresses, then sets everything up. In the
app, each parent links it once in **More > Family and sign-in > Link my Cloudflare Access sign-in**.

## Keeping it up to date

Run the setup script again, or `npm run deploy` in your copy. It keeps your database and setup key.
If you used the Deploy button, Cloudflare redeploys whenever your GitHub copy changes.

## What's inside

- `src/worker.js`: the server.
- `migrations/`: the database tables.
- `wrangler.jsonc`: Cloudflare settings. `SERVER_MODE` must stay `private`.
- `setup.mjs`, `setup.sh`, `setup.ps1`: the setup script and its one-line installers.
- `access.mjs`: optional Cloudflare Access sign-in for parents.

Questions: [support@oikosly.com](mailto:support@oikosly.com)
