// Twinpaste API: stores encrypted clips it cannot read.
//
// This Worker only authenticates and routes. Each request carries a 32-byte
// vault secret that the client derived from the vault key (a different half of
// the KDF output than the AES key, which never leaves the device). We address
// the vault's Durable Object by SHA-256(secret) and never store the secret.
//
//   /api/server              public: is this server claimed yet?
//   /api/vault               create / inspect / delete the caller's vault
//   /api/clips[/:id]         list (?rev=), add, pin, delete
//   /api/blobs/:clip/:idx    encrypted file chunks
//   /api/ws                  WebSocket: "something changed" pokes
//   /api/link/:channel       relay for linking a new device by QR (E2E encrypted)
//   /api/turn                short-lived TURN credentials for direct transfers (optional)
import { LIMITS, json, err, readBody } from './util.js';

export { Vault } from './vault.js';
export { Registry } from './registry.js';

const CORS = {
  'Access-Control-Allow-Origin': '*', // the Android app calls from its own origin; auth is a header, never a cookie
  'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '86400',
};

function withCors(res) {
  if (res.status === 101) return res; // WebSocket handshakes pass through untouched
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(CORS)) out.headers.set(k, v);
  return out;
}

const SECRET = /^[A-Za-z0-9_-]{43}$/; // 32 bytes, base64url, no padding

function credential(request) {
  const auth = /^Vault (\S+)$/.exec(request.headers.get('Authorization') || '');
  if (auth) return SECRET.test(auth[1]) ? auth[1] : null;
  // Browsers can't set headers on a WebSocket, so there the secret rides in the subprotocol list.
  const protocols = (request.headers.get('Sec-WebSocket-Protocol') || '').split(',').map((s) => s.trim());
  if (protocols[0] === 'twinpaste' && SECRET.test(protocols[1] || '')) return protocols[1];
  return null;
}

async function vaultIdFor(secret) {
  const b64 = secret.replace(/-/g, '+').replace(/_/g, '/') + '=';
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  if (bytes.length !== 32) return null;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function route(request, env, url) {
  const path = url.pathname.replace(/\/+$/, '');
  const method = request.method;
  const registry = env.REGISTRY.get(env.REGISTRY.idFromName('registry'));

  if (path === '/api/health') return json({ ok: true });
  if (path === '/api/server' && method === 'GET') return registry.fetch('https://registry/info');

  // The device waiting to be linked has no vault yet, so reading its channel is public.
  // Channel ids are unguessable and the payload is encrypted to a key only that device holds.
  const link = /^\/api\/link\/([A-Za-z0-9_-]{16,64})$/.exec(path);
  if (link && method === 'GET') return registry.fetch(`https://registry/link/${link[1]}`);

  const secret = credential(request);
  const vaultId = secret && (await vaultIdFor(secret));
  if (!vaultId) return err(401, 'missing or malformed vault credential', 'bad_credential');

  if (link && method === 'POST') {
    const body = await readBody(request, LIMITS.maxLinkBody);
    if (body === null) return err(413, 'link message too large');
    return registry.fetch(`https://registry/link/${link[1]}`, { method: 'POST', body, headers: { 'X-Vault-Id': vaultId } });
  }

  if (path === '/api/turn' && method === 'GET') return turn(env, vaultId);

  if (!/^\/api\/(vault|ws|clips|blobs)(\/|$)/.test(path)) return err(404, 'not found');

  // Hand over to the vault's own object. It gets the vault id, never the secret.
  const headers = new Headers(request.headers);
  headers.delete('Authorization');
  headers.delete('Sec-WebSocket-Protocol');
  headers.set('X-Vault-Id', vaultId);
  return env.VAULT.get(env.VAULT.idFromName(vaultId)).fetch(new Request(request, { headers }));
}

// Optional TURN relay (Cloudflare Realtime). When two devices can't reach each other
// directly, it forwards their already-encrypted traffic without storing it. It's off
// unless the TURN_KEY_ID and TURN_KEY_API_TOKEN secrets are set, and only devices in a
// vault on this server get credentials, which expire after a day.
// Credentials are per vault and short-lived, so a vault's users can't hand one out for
// others to relay arbitrary traffic on the server owner's bill for long.
const turnCache = new Map(); // vault id -> { at, iceServers }
const TURN_TTL_S = 3600;

async function turn(env, vaultId) {
  if (!env.TURN_KEY_ID || !env.TURN_KEY_API_TOKEN) return json({ iceServers: [] });
  const check = await env.VAULT.get(env.VAULT.idFromName(vaultId)).fetch('https://vault/api/vault', { headers: { 'X-Vault-Id': vaultId } });
  if (!check.ok) return check;
  const cached = turnCache.get(vaultId);
  if (cached && Date.now() - cached.at < (TURN_TTL_S / 2) * 1000) return json({ iceServers: cached.iceServers });
  const res = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.TURN_KEY_ID)}/credentials/generate-ice-servers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ttl: TURN_TTL_S }),
  });
  if (!res.ok) {
    console.error('TURN credentials failed', res.status);
    return json({ iceServers: [] });
  }
  const data = await res.json();
  const iceServers = Array.isArray(data.iceServers) ? data.iceServers : [];
  if (turnCache.size > 500) turnCache.clear();
  turnCache.set(vaultId, { at: Date.now(), iceServers });
  return json({ iceServers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) {
      // The web app is served by Workers Assets before we get here; anything else is a 404.
      return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
    }
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (env.LIMITER) {
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const { success } = await env.LIMITER.limit({ key: ip });
      if (!success) return withCors(err(429, 'too many requests, slow down', 'rate_limited'));
    }
    try {
      return withCors(await route(request, env, url));
    } catch (e) {
      console.error(e);
      return withCors(err(500, 'server error'));
    }
  },
};
