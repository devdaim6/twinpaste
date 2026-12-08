# ClipVault

Your own end-to-end encrypted clipboard between your devices. Copy on your laptop, paste on your phone. You run it on Cloudflare's free plan, and the server only ever stores ciphertext.

<p align="center">
  <img src="docs/screenshots/phone.png" alt="ClipVault on a phone: recent clips with copy, pin and delete" width="300">
  <img src="docs/screenshots/desktop.png" alt="ClipVault on a laptop" width="520">
</p>

- Works in any browser and installs as an app on iPhone, iPad, Mac, Windows and Linux. There is also a native Android app and a command-line tool.
- Clips reach your other devices over a WebSocket in about a tenth of a second.
- Send files up to 25 MB, such as photos and PDFs. They are encrypted in 1 MB chunks, and images get a preview.
- Connect a phone by scanning a QR code with its camera. A new device can also show a code for a connected one to scan.
- One-time clips suit passwords and login codes. They stay hidden until you reveal them and are deleted after the first copy, or after 10 minutes.
- Pinned clips stay until you delete them. Everything else is deleted after 7 days. Search finds any clip by its text, file name or device.
- On Android, ClipVault appears in the share sheet (several files at once) and in the menu for selected text, and adds a Quick Settings tile and launcher shortcuts.
- The first vault you create claims your server, so nobody else can use your address or your free quota.

## How the encryption works

Your **vault key** is 24 random characters (120 bits), like `7K2M-QX9D-…`. Every device derives two values from it with PBKDF2-SHA256:

- an **AES-256-GCM key** that encrypts every clip and file chunk on the device, and never leaves it;
- a **vault secret** that the device sends to address the vault. The server only keeps its SHA-256 hash.

The server sees ciphertext, sizes and timestamps. It never sees the key, your text, file names or device names. Pairing links put the key in the URL fragment (`#k=…`), which browsers never send to a server. Linking a device the other way round uses a one-time ECDH key exchange, so the server can't read the key it relays. Details and limits are in [SECURITY.md](SECURITY.md).

## Deploy your own (free, about 5 minutes)

You need [Node.js 22+](https://nodejs.org) and a free [Cloudflare account](https://dash.cloudflare.com/sign-up).

```sh
git clone https://github.com/devdaim6/clipvault.git
cd clipvault
./deploy.sh
```

`deploy.sh` installs Wrangler, opens a browser window to log in to Cloudflare the first time, and deploys. It prints your address, something like `https://clipvault.<your-subdomain>.workers.dev`.

Then:

1. Open that address on your laptop and press **Open vault**. Save the vault key in your password manager.
2. Scan the QR code with your phone's camera and tap **Open vault**.
3. On iPhone, tap **Share → Add to Home Screen** to install it as an app.

Everything runs on Cloudflare's free plan, using Workers and Durable Objects with SQLite storage. The free plan allows 100,000 requests a day; a day of heavy clipboard use is a few thousand.

### Settings

Set these in [`worker/wrangler.toml`](worker/wrangler.toml) and run `./deploy.sh` again.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TTL_DAYS` | `7` | Unpinned clips are deleted after this many days |
| `MAX_VAULTS` | `1` | How many vaults this server accepts. Raise it to share the server with family or friends; each vault stays separate and private |

To use your own domain, add a [custom domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/) to the `clipvault` Worker in the Cloudflare dashboard.

## Android app

Download `app-release.apk` from the [releases page](../../releases), or build it yourself with JDK 17+ and the Android SDK:

```sh
cd android
./gradlew assembleRelease      # → app/build/outputs/apk/release/app-release.apk
```

On first launch, enter your server address, then scan the QR code shown on another device. The app is a small native shell that bundles the same web app, so it opens without downloading anything and only ever talks to your server. It needs Android 10 or newer.

> The release build is signed with the debug key so it installs directly. To publish on Google Play, create your own signing key and change `signingConfig` in `android/app/build.gradle`.

## Command line

```sh
cd cli && npm link           # makes `clipvault` available everywhere (Node 22+)

clipvault login "https://clipvault.you.workers.dev/#k=XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
echo "hello" | clipvault send
clipvault send --file report.pdf
clipvault latest | pbcopy     # newest text clip
clipvault watch --copy        # put every clip from your phone on this computer's clipboard
```

The pairing link is under **Pair device → Copy link** in the app.

## Develop

```sh
npm run dev        # local server with the web app at http://localhost:8787
npm test           # end-to-end tests against a throwaway local server
```

Phones can't use `localhost`, and browsers only allow the encryption on https. To try a phone against your local server, run `cloudflared tunnel --url http://localhost:8787` and open the https address it prints.

| Path | What's there |
| --- | --- |
| `web/` | The app: plain HTML, CSS and JavaScript modules, no build step. `crypto.js` and `vault-client.js` hold all the cryptography and the protocol |
| `worker/` | The Cloudflare Worker (routing and auth) and Durable Objects (one per vault, plus a registry) |
| `android/` | The Android app: one Activity with a WebView, a JavaScript bridge and a Quick Settings tile |
| `cli/` | The `clipvault` command |
| `tools/` | Icon generator |

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to send changes.

## License

[MIT](LICENSE). Bundles [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT) and [jsQR](https://github.com/cozmo/jsQR) (Apache 2.0); their licenses are in `web/vendor/`.
