#!/usr/bin/env bash
# Deploy ClipVault to your Cloudflare account (free plan is enough).
# Safe to run again: it updates the existing deployment and keeps your data.
set -euo pipefail
cd "$(dirname "$0")/worker"

if ! command -v node >/dev/null 2>&1; then
  echo "ClipVault needs Node.js 22 or newer: https://nodejs.org" >&2
  exit 1
fi
major=$(node -p 'process.versions.node.split(".")[0]')
if [ "$major" -lt 22 ]; then
  echo "ClipVault needs Node.js 22 or newer (you have $(node -v))." >&2
  exit 1
fi

echo "Installing Wrangler…"
npm ci --no-fund --no-audit --loglevel=error

if ! npx wrangler whoami >/dev/null 2>&1; then
  echo "Log in to Cloudflare in the browser window that opens…"
  npx wrangler login
fi

echo "Deploying…"
npx wrangler deploy | tee /dev/stderr | grep -Eo 'https://[^ ]+\.workers\.dev' | head -1 > .last-url || true

url=$(cat .last-url 2>/dev/null || true)
rm -f .last-url
echo
if [ -n "$url" ]; then
  echo "ClipVault is live at $url"
  echo "Open it, press \"Open vault\", then scan the QR code with your phone."
else
  echo "Deployed. Your address is shown above (https://clipvault.<your-subdomain>.workers.dev)."
fi
