# Oikosly hub server

This is the server for [Oikosly](https://oikosly.com), a private family hub for your household's
calendar, chores, meals and more, on Apple TV, iPad and iPhone.

Run it on your own free Cloudflare account and your family's hub lives only there: Oikosly never
receives it. It uses Cloudflare Workers and a D1 database, both on Cloudflare's free plan.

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

## Keeping it up to date

Run the setup script again, or `npm run deploy` in your copy. It keeps your database and setup key.
If you used the Deploy button, Cloudflare redeploys whenever your GitHub copy changes.

## What's inside

- `src/worker.js`: the server.
- `migrations/`: the database tables.
- `wrangler.jsonc`: Cloudflare settings. `SERVER_MODE` must stay `private`.
- `setup.mjs`, `setup.sh`, `setup.ps1`: the setup script and its one-line installers.

Questions: [support@oikosly.com](mailto:support@oikosly.com)
