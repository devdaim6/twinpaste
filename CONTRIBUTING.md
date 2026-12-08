# Contributing

Thanks for helping. Bug reports, fixes and small focused features are all welcome.

## Set up

You need Node.js 22+. For the Android app you also need JDK 17+ and the Android SDK (compile SDK 36).

```sh
npm install --prefix worker
npm run dev      # http://localhost:8787
npm test         # starts a throwaway server, runs every end-to-end test, stops it
```

The web app has no build step: edit files in `web/` and reload. To build the Android app, run `cd android && ./gradlew assembleDebug lintDebug`.

## Guidelines

- Keep it free of dependencies. The web app uses plain modules and the browser's WebCrypto, the Worker uses only the Workers runtime, and the Android app has no libraries. Please keep it that way unless there's no reasonable alternative.
- Change the protocol in one place. `web/crypto.js` and `web/vault-client.js` are shared by the web app, the Android app, the CLI and the tests.
- Never weaken the encryption. The server must never receive plaintext, file names, device names or anything that leads to the AES key. If a change touches `crypto.js`, the key derivation or the wire format, explain why in the pull request and keep old clips readable.
- Add a test in `worker/test/e2e.mjs` for every fixed bug or new endpoint.
- Match the existing style: 2-space indentation, single quotes, semicolons, and comments that explain why rather than what.

## Pull requests

1. Fork, and branch from `main`.
2. Make your change and run `npm test`. CI also builds and lints the Android app.
3. Describe what changed and why. Screenshots help for UI changes.

Please report security problems privately, as described in [SECURITY.md](SECURITY.md).
