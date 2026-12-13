# Twinpaste

Your own end-to-end encrypted clipboard between your devices. Copy on your laptop, paste on your phone. You run it on Cloudflare's free plan, and the server only ever stores ciphertext.

<p align="center">
  <img src="docs/screenshots/phone.png" alt="Twinpaste on a phone: recent clips with copy, pin and delete" width="300">
  <img src="docs/screenshots/desktop.png" alt="Twinpaste on a laptop" width="520">
</p>

## Get started

You need a free [Cloudflare account](https://dash.cloudflare.com/sign-up). No credit card, no terminal.

1. Click the button. Cloudflare copies Twinpaste into your GitHub account and deploys it to your own free plan.

   [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/devdaim6/twinpaste)

2. Open the address it gives you, like `https://twinpaste.<you>.workers.dev`, and press **Open vault**. Do this right away: the first vault claims your server. Save the vault key in your password manager.
3. Scan the QR code with your phone's camera and tap **Open vault**. On iPhone, tap **Share → Add to Home Screen** to use it like an app.

To deploy from a terminal instead, with [Node.js 22+](https://nodejs.org):

```sh
git clone https://github.com/devdaim6/twinpaste.git
cd twinpaste
./deploy.sh
```

## What it does

- Works in any browser and installs as an app on iPhone, iPad, Mac, Windows and Linux. There is also an Android app and a command-line tool.
- Clips reach your other devices in a fraction of a second. By default they go device to device and the server stores none of their content: each device keeps its own encrypted history, and devices that were offline catch up when they're online together with one that has the clips.
- Files go straight from device to device when both have Twinpaste open, over an encrypted WebRTC connection. They are never stored on the server and have no size limit. Small files are fetched as soon as they arrive.
- If you turn on server storage in Settings, clips and files also reach a device that is offline at the time: text is kept on the server until it expires, and a file is stored encrypted (up to 25 MB) and deleted after 7 days. Downloads can start while it uploads, either side can stop a transfer, and a dropped connection or reload picks up where it left off.
- Files are encrypted in 1 MB chunks either way, and images get a preview.
- Connect a phone by scanning a QR code with its camera. A new device can also show a code for a connected one to scan.
- One-time clips suit passwords and login codes. They stay hidden until you reveal them and are deleted after the first copy, or after 10 minutes.
- Pinned clips stay until you delete them. Everything else is deleted after 7 days. Search finds any clip by its text, file name or device.
- On Android, Twinpaste appears in the share sheet (several files at once) and in the menu for selected text, and adds a Quick Settings tile and launcher shortcuts.

Everything runs on Cloudflare's free plan, using Workers and Durable Objects with SQLite storage. The free plan allows 100,000 requests a day; a day of heavy clipboard use is a few thousand.

## Android app

[Download twinpaste.apk](https://github.com/devdaim6/twinpaste/releases/latest/download/twinpaste.apk) from the latest release and open it to install. It needs Android 10 or newer. On first launch, enter your server address, then scan the QR code shown on another device.

To get updates automatically, add `https://github.com/devdaim6/twinpaste` in [Obtainium](https://github.com/ImranR98/Obtainium).

## Desktop tray app

For Windows, macOS and Linux. Download it from the [latest release](https://github.com/devdaim6/twinpaste/releases/latest): the `.exe` for Windows, the `.dmg` for macOS, or the `.AppImage` or `.deb` for Linux. On first launch, paste your server's address, or a pairing link from **Pair device → Copy link** on a connected device.

It sits in the system tray and:

- sends what you copy to your other devices, and puts what they send on your clipboard, ready to paste;
- never sends a copy that a password manager marks as secret (KeePassXC, 1Password, Bitwarden and others mark them);
- adds shortcuts: <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>C</kbd> sends the clipboard now, <kbd>Ctrl</kbd>+<kbd>Alt</kbd>+<kbd>V</kbd> puts the latest clip on it (<kbd>⌘</kbd> instead of <kbd>Ctrl</kbd> on a Mac);
- shows a notification when a clip arrives, and can start when you log in.

Each of these can be turned off from the tray menu. On Linux with Wayland (Ubuntu's default), Wayland doesn't let background apps read the clipboard, so the app restarts itself under XWayland, the way clipboard managers like CopyQ do. The builds aren't code-signed yet, so Windows SmartScreen and macOS Gatekeeper ask you to confirm the first time you open it (on a Mac, right-click the app and choose **Open**).

The app is your own server's web app inside a small shell (`desktop/`), so it always matches the version your server runs. To run it from source: `cd desktop && npm install && npm start`.

## Command line

```sh
cd cli && npm link           # makes `twinpaste` available everywhere (Node 22+)

twinpaste login "https://twinpaste.you.workers.dev/#k=XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
echo "hello" | twinpaste send
twinpaste send --file report.pdf
twinpaste latest | pbcopy     # newest text clip
twinpaste watch --copy        # put every clip from your phone on this computer's clipboard
```

The pairing link is under **Pair device → Copy link** in the app.

Text goes device to device here too: `send` delivers it to the devices that have Twinpaste open, `latest` and `list` ask them for what you missed, and `watch` stays connected. If no other device is online, the clip waits on this computer and goes out the next time `twinpaste` runs while one is. Add `--via-server` to store a clip on the server instead. Files from the command line always go through the server.

## How the encryption works

Your **vault key** is 24 random characters (120 bits), like `7K2M-QX9D-…`. Every device derives two values from it with PBKDF2-SHA256:

- an **AES-256-GCM key** that encrypts every clip and file chunk on the device, and never leaves it;
- a **vault secret** that the device sends to address the vault. The server only keeps its SHA-256 hash.

The server sees ciphertext, sizes and timestamps. It never sees the key, your text, file names or device names. Pairing links put the key in the URL fragment (`#k=…`), which browsers never send to a server. Linking a device the other way round uses a one-time ECDH key exchange, so the server can't read the key it relays. Details and limits are in [SECURITY.md](SECURITY.md).

## Settings

Change these in [`wrangler.toml`](wrangler.toml), then deploy again. If you used the button, edit the file in your copy of the repository on GitHub and Cloudflare redeploys it for you.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TTL_DAYS` | `7` | Unpinned clips are deleted after this many days |
| `MAX_VAULTS` | `1` | How many vaults this server accepts. Raise it to share the server with family or friends; each vault stays separate and private |

### Optional: a relay for networks that block direct transfers

Files go straight between your devices. Some mobile and office networks block that. A TURN relay gets around it: it passes the already-encrypted file through Cloudflare and stores nothing. It's off unless you set it up, and it isn't free: Cloudflare charges about $0.05 per GB that goes through the relay. It's only used when a direct connection fails.

1. In the Cloudflare dashboard, open **Realtime → TURN Server** and create a key. Copy the key ID and the secret (the secret is shown once).
2. Give them to your Worker:
   ```sh
   npx wrangler secret put TURN_KEY_ID
   npx wrangler secret put TURN_KEY_API_TOKEN
   ```
3. Each device can turn the relay off under **Settings → Files**.

To use your own domain, add a [custom domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/) to the `twinpaste` Worker in the Cloudflare dashboard.

## Develop

```sh
npm install
npm run dev        # local server with the web app at http://localhost:8787
npm test           # end-to-end tests against a throwaway local server
```

Phones can't use `localhost`, and browsers only allow the encryption on https. To try a phone against your local server, run `cloudflared tunnel --url http://localhost:8787` and open the https address it prints.

| Path | What's there |
| --- | --- |
| `web/` | The app: plain HTML, CSS and JavaScript modules, no build step. `crypto.js` and `vault-client.js` hold all the cryptography and the protocol |
| `worker/` | The Cloudflare Worker (routing and auth) and Durable Objects (one per vault, plus a registry) |
| `android/` | The Android app: one Activity with a WebView, a JavaScript bridge and a Quick Settings tile. Build it with `npm run android` (JDK 17+ and the Android SDK) |
| `cli/` | The `twinpaste` command |
| `site/` | The project website, published to GitHub Pages |
| `tools/` | Icon generator |

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to send changes.

## License

[MIT](LICENSE). Bundles [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT) and [jsQR](https://github.com/cozmo/jsQR) (Apache 2.0); their licenses are in `web/vendor/`.
