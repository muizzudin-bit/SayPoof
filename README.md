# SayPoof

<p align="center"><img src="docs/logo.png" alt="SayPoof logo" width="320"></p>

Secure chat with disappearing messages.

Password-protected, self-destructing rooms for sending messages, images and files, with no account and no phone number. Built for sending work to friends from lab or public computers without logging in to WhatsApp.

Runs entirely on Cloudflare: Workers (site + API), Durable Objects (one per room) and R2 (encrypted files).

## Opening a room

There are no room links. Go to the site, type the room password, and SayPoof finds the room. The browser turns the password into three things with PBKDF2 (600,000 rounds, SHA-256, a fixed site salt): the room ID, an AES-256-GCM key, and an access token. Only the room ID and a hash of the token ever reach the server.

Because the password alone finds the room:

- Room passwords must be at least 16 characters. The Generate button makes ones like `cinder-tamarind-8121-moose`.
- Two rooms cannot share a password. Creating a room with a password that is already in use is refused.
- Each IP gets 10 wrong passwords every 10 minutes on the home page.

## How privacy works

- The password never leaves the browser. The AES key derived from it encrypts every message, image and file.
- The server stores only a SHA-256 hash of the access token, the encrypted data, and file sizes. It cannot read messages, file names or file contents, even if your Cloudflare account were opened.
- Nothing is kept in the browser's storage. Reloading the page asks for the password again.

## Live updates

Each open room keeps a WebSocket to its Durable Object. When someone sends a message or file, the room pushes it to everyone straight away, so browsers do not need to keep asking the server. The socket uses Cloudflare's hibernation API, so an idle room costs nothing while it waits. Networks that block WebSockets fall back to checking every 3 seconds (every 15 seconds when the tab is in the background).

## Limits

| Item | Limit |
| --- | --- |
| File size | 100 MB per file (sent in 20 MB encrypted parts) |
| Storage per room | 500 MB |
| Messages per room | 5,000 |
| Room lifetime | 1 hour, 24 hours or 7 days |
| Image previews | Shown inline up to 25 MB |

## Auto-delete

Each room sets a Durable Object alarm for its exact expiry time. When it fires, the room deletes every R2 object under its prefix, aborts unfinished uploads and erases its own database. After expiry the API also refuses all access, even before the alarm finishes. "Delete room now" in the room menu does the same thing immediately.

Optional safety net: in the Cloudflare dashboard go to R2, open the `saypoof-files` bucket, Settings, Object lifecycle rules, and add a rule that deletes objects after 8 days (longer than the 7-day maximum room).

## Deploy

You need Node.js 18+ and a Cloudflare account (the Free plan is enough).

```bash
npm install
npx wrangler login
npx wrangler r2 bucket create saypoof-files
npx wrangler secret put CREATE_CODE     # type the access code you will give your friends
npx wrangler deploy
```

The deploy prints your URL, for example `https://saypoof.<your-subdomain>.workers.dev`. You can add a custom domain later in the Workers dashboard.

`CREATE_CODE` is optional but recommended: only people who know it can create rooms, so strangers cannot use your storage. Anyone with a room link and its password can still join. To remove the requirement, run `npx wrangler secret delete CREATE_CODE`.

## Run locally

```bash
echo "CREATE_CODE=test123" > .dev.vars
npx wrangler dev
```

Open http://localhost:8787. Local R2 and Durable Objects are simulated, nothing touches your real account.

## Files

```
wrangler.jsonc      Cloudflare config (assets, Durable Object, R2 binding)
src/worker.js       API routes and the Room Durable Object
public/index.html   The four screens: home, create, join, room
public/app.js       Client logic and all encryption
public/style.css    Styles
public/_headers     Security headers (CSP, no referrer, no framing)
```

## Tips for lab computers

- Open the site in an incognito or private window.
- Move downloaded files to your USB drive, then clear the Downloads folder.
- Close the tab when you are done. The key only lives in that tab's memory.
