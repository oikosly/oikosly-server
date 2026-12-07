# Set up Oikosly with your AI assistant

If you use an AI assistant that can run commands on your computer (for example Claude Code, or another
assistant with a terminal), copy everything in the box below and paste it in. It walks your assistant
through the same steps as the setup script. You'll still sign in to Cloudflare yourself in your browser.

```text
Please help me set up my family's own Oikosly hub server on my free Cloudflare account.
The server code is public at https://github.com/oikosly/oikosly-server.

Do these steps on my computer, explaining each one in plain words before you run it:

1. Check that Node.js 18 or newer is installed (node -v). If it isn't, stop and tell me to install
   the LTS version from https://nodejs.org.
2. Download the repository into a folder called oikosly-hub in my home folder
   (git clone, or download https://github.com/oikosly/oikosly-server/archive/refs/heads/main.zip and unzip it).
3. In that folder, run:  node setup.mjs
   It installs Cloudflare's Wrangler tool, opens my browser so I can sign in to Cloudflare (I'll do
   that part myself), makes a free D1 database called oikosly-hub, sets up its tables, makes a setup
   key, and puts the server live as a free Worker called oikosly-hub.
   If it asks "Ok to proceed?" for the database tables, the answer is yes.
   If Cloudflare asks me to choose a workers.dev name, ask me what name I want.
4. When it finishes, show me the Server address and Setup key it printed. They are also saved in
   .oikosly-setup.txt in that folder.

Rules:
- Don't change SERVER_MODE in wrangler.jsonc. It must stay "private".
- Don't post my setup key anywhere, put it in a chat with anyone else, or commit it to git.
- Don't upgrade me to a paid Cloudflare plan. Everything here fits the free plan.
- If a step fails, show me the error and what you think it means before trying something else.
```

When it's done, open the Oikosly app, choose **Your own Cloudflare**, and type the server address and
setup key.

## Optional: parents sign in with Cloudflare Access

After your hub is running, you can let parents sign in on a new device with Cloudflare Access (an email
code or a passkey) instead of a join code. First turn on Cloudflare Zero Trust yourself at
https://one.dash.cloudflare.com (Free plan), and make an API token as the README says. Then paste this:

```text
In my oikosly-hub folder, run:  node access.mjs
It will ask me for a Cloudflare API token and my parents' email addresses. Let me type the token myself;
don't ask me to paste it into this chat, and don't save it anywhere. If it says Zero Trust isn't turned on,
stop and tell me, because turning it on is my step. Don't change any other Cloudflare Access settings.
```
