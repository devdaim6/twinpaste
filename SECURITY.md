# Security

## Reporting a vulnerability

Please report security problems privately through GitHub's **Report a vulnerability** button on the Security tab of this repository, not in a public issue. Include steps to reproduce. You should get a reply within a week.

## Design

Twinpaste is built so that the server, and anyone who controls it, can't read your clips.

**Vault key.** 24 characters from Crockford's base32 alphabet, generated on the device: 120 bits from `crypto.getRandomValues`. You can type it with any case, spaces or dashes; `O` is read as `0` and `I`/`L` as `1`.

**Key derivation.** `PBKDF2-SHA256(key, salt = "twinpaste/v1", 210 000 iterations) → 64 bytes`.
The first 32 bytes are the AES-256-GCM key. The last 32 bytes are the *vault secret*. The secret is sent with every request (`Authorization: Vault <secret>`), and the server addresses the vault by `SHA-256(secret)`, so it stores neither the secret nor anything that leads to the AES key.

**Clips.** Each clip is a small JSON header (the text, or a file's name, type, size and preview) encrypted with AES-256-GCM under a fresh random 96-bit IV, with the clip's id as additional authenticated data, so a header can't be moved onto another clip. Device names and the one-time flag are inside the encryption. Received file names and types are sanitized before use, because anyone with the key can write a clip.

**Files.** Split into 1 MB chunks, each sealed separately. The clip is published first, so other devices can fetch chunks while the rest upload, and interrupted transfers resume from the chunks already stored. The additional authenticated data is `twinpaste/v1/blob/<clip id>/<index>/<count>`, so a server that swaps, reorders, drops or replays chunks causes decryption to fail.

**Pairing link.** `https://server/#k=<key>`. The key is in the URL fragment, which browsers do not send in requests. The app removes it from the address bar and history as soon as it loads.

**Linking a device by showing a code.** The new device generates a one-time P-256 key pair and shows `#link=<channel>.<public key>` as a QR code. A connected device scans it, derives a shared key with ECDH and HKDF-SHA256 (bound to both public keys and the channel), and posts the vault key encrypted with AES-256-GCM. The server relays it once and deletes it, only lets devices that already belong to a vault post, and keeps the first answer: a second one for the same code is refused. Because the public key travels from screen to camera, the server can't substitute its own. Both devices show an 8-character code (40 bits) derived from that public key, and the connected device asks you to check it matches before sending the key, so a link or QR code from someone else can't trick you into adding their device.

**Direct transfers.** By default files are not stored on the server. The server keeps only the clip's encrypted header, and the file stays on the device that sent it. When another device asks for it, the two connect with WebRTC (a public STUN server, `stun.cloudflare.com`, helps them find a route) and the sender streams the same AES-256-GCM chunks it would otherwise upload, so the receiver checks every byte with the vault key. The connection setup messages pass through the vault's WebSocket sealed with the vault key and bound to both connections, so the server can't read them, change them or point them elsewhere. That also covers the connection's DTLS fingerprint, so the server can't put itself in the middle. If the server owner sets up a TURN relay (optional), devices that can't connect directly route through Cloudflare's TURN service; it forwards the same encrypted chunks and stores nothing. Only devices in a vault get its credentials, which are issued per vault and expire after an hour. If server storage is turned on in Settings, a file is uploaded instead when no other device is online, or later when a device asks for it and the two can't connect directly.

**Text without the server.** With server storage off (the default), a text clip travels as a sealed message through the vault's WebSocket: the server relays it to the devices online at that moment and keeps nothing. Each device stores its copy in IndexedDB, sealed with the vault key, and hands recent clips to a device that comes online, so they spread without the server. Deletes travel the same way and leave a tombstone until the clip would have expired, so a device that missed the delete can't bring the clip back. The server sees the size and timing of these relayed messages, not their content. A clip reaches a device only when some device holding it is online at the same time.

**Messages between devices.** Every sealed device-to-device message carries a timestamp and a random nonce inside the encryption, so the server can't replay an old one (for example to make a device resend its history or hand out a file again); devices drop anything older than five minutes or already seen, which means their clocks need to agree to within a few minutes. Clips received this way are rebuilt from known fields with bounded dates and pin times, deletes leave tombstones that can be extended but never shortened, each device keeps at most 200 such clips, and history requests are answered at most every 30 seconds per device. Big messages travel in at most 64 pieces, catch-up is sent in batches that fit, and a device reassembles at most 8 messages and serves at most 3 files at once. The STUN/TURN list from the server is filtered to public stun:/turn: addresses.

**Desktop app.** The tray app bundles the web app and serves it to itself from `twinpaste://app/`; the server never supplies code to it. Its pages may only connect to the server you configured, only its own top frame can talk to the main process, and only it gets the camera (never the microphone). It sends what you copy automatically, but skips anything a password manager marks as secret, and if the clipboard can't say whether a copy is marked, it doesn't send it. On Linux under Wayland it restarts itself under XWayland, since Wayland doesn't let background apps read the clipboard.

**Pairing names a server.** A pairing link or QR code also says which server the vault is on. When the Android app is given one for a server it isn't using yet, it shows that server's name and asks before switching, and you still press **Open vault** yourself. After that, the app's content security policy only lets it connect to that server.

**Android.** The **Send clipboard** and **Copy latest** shortcuts and the Quick Settings tile go through a component other apps can't open, so another app can't make Twinpaste upload your clipboard or copy a clip. Release APKs are only ever signed with the project's release key; the release build fails without it.

**Server.** A Cloudflare Worker routes requests to one SQLite-backed Durable Object per vault. By default the first vault claims the server (`MAX_VAULTS = 1`), so nobody else can use it. Clips expire after `TTL_DAYS` unless pinned, and limits apply to clip count, storage, file size and pending uploads.

## What the server can see

- When clips are created, deleted or pinned, and how big they are (ciphertext sizes).
- How many devices are connected, and their IP addresses (as any web server can). Each connection gets a random id for the session so devices can find each other; the server relays their sealed setup messages and sees when they talk.
- When each clip expires and whether it is pinned.
- That a vault exists, identified only by a hash.

It cannot see clip text, file contents, file names, device names or the vault key.

## Limits of the design

- Whoever serves the web app can change it. If you open the web app from a server you don't control, that server could send JavaScript that reads your key. This applies to every web-based end-to-end encrypted app. Run your own server, or use the Android app, which bundles the code instead of loading it.
- The key is the only secret. Anyone with your vault key, or a photo of a pairing QR code, can read and write your clips. If it leaks, create a new vault and delete the old one in **Settings → Delete vault**.
- Devices store the key. The vault key is kept in the browser's local storage, or in the Android app's private storage, which is excluded from backups. A device that is compromised, or unlocked in someone else's hands, exposes the vault. Use **Disconnect this device** on devices you stop using. While a file is uploading, the device also keeps that file in the browser's IndexedDB so the upload can resume after a reload; a half-finished download keeps its chunks there still encrypted. A file sent directly is kept there too until the clip expires or is deleted, so the sending device can still hand it over. All of these are removed when the transfer finishes, is cancelled, or the device disconnects.
- The app always generates keys. If you type your own instead, its strength is only as good as what you typed.
- Claim your server straight away. Until the first vault is created, anyone who finds your server's address can claim it. Create your vault right after deploying (and after **Delete vault**, if you deleted it). Raise `MAX_VAULTS` only for people you trust.
- Others can use up your request quota. The free plan allows a fixed number of requests a day. Someone who knows your address can spend that quota with junk requests, which makes the service stop until the next day. They still can't read or change your clips. The Worker caps each IP address at 600 requests a minute, which slows this down. For a stricter limit, add a [rate limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) for `/api/` in the Cloudflare dashboard.
- Delete and one-time are only as good as the server. An honest server deletes clips for good, but a hostile one could keep a copy of the ciphertext and serve it again later. It still can't read it.
- There is no forward secrecy. One key encrypts everything in the vault, so a leaked key exposes all clips that haven't expired. Short expiry and one-time clips limit how much that is.
