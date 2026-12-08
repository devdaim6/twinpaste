// Shared limits and small helpers for the Worker and its Durable Objects.

export const LIMITS = {
  maxClips: 100,                       // per vault, oldest unpinned evicted first
  maxPinned: 25,
  maxVaultBytes: 250 * 1024 * 1024,    // envelopes + file chunks, per vault
  maxEnvelopeChars: 1_400_000,         // base64 ciphertext of a clip's metadata/text (~1 MB of text)
  chunkBytes: 1024 * 1024,             // plaintext bytes per file chunk
  maxChunkBody: 1024 * 1024 + 64,      // + 12-byte IV and 16-byte GCM tag, with headroom
  maxChunks: 25,                       // => 25 MB files
  maxPendingBytes: 64 * 1024 * 1024,   // uploads in flight (chunks without a clip yet)
  orphanMs: 60 * 60 * 1000,            // abandoned uploads are dropped after an hour idle
  minTtlSeconds: 60,
  defaultTtlDays: 7,
  maxSockets: 32,
  linkTtlMs: 5 * 60 * 1000,            // device-link messages wait at most 5 minutes
  maxLinks: 64,
  maxLinkBody: 4096,
  maxSignalChars: 65_536,              // one sealed device-to-device message (WebRTC setup or a piece of a clip)
};

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

/** JSON error. `code` is a stable machine-readable reason the clients switch on. */
export function err(status, message, code) {
  return json(code ? { error: message, code } : { error: message }, status);
}

/** Read a request body, refusing anything over `max` bytes. Returns null when too large. */
export async function readBody(request, max) {
  if (Number(request.headers.get('Content-Length')) > max) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const parts = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

export async function readJson(request, max) {
  const raw = await readBody(request, max);
  if (raw === null) return { tooLarge: true };
  try {
    return { value: JSON.parse(new TextDecoder().decode(raw)) };
  } catch {
    return { invalid: true };
  }
}

export function ttlDays(env) {
  const days = Number(env.TTL_DAYS);
  return days > 0 ? days : LIMITS.defaultTtlDays;
}

/** Shortest lifetime a clip may ask for. Overridable so tests can watch a clip expire in seconds. */
export function minTtlSeconds(env) {
  const n = Number(env.MIN_TTL_SECONDS);
  return n > 0 ? n : LIMITS.minTtlSeconds;
}

export function publicLimits(env) {
  return {
    maxClips: LIMITS.maxClips,
    maxPinned: LIMITS.maxPinned,
    maxBytes: LIMITS.maxVaultBytes,
    maxFile: LIMITS.chunkBytes * LIMITS.maxChunks,
    chunk: LIMITS.chunkBytes,
    ttlDays: ttlDays(env),
  };
}
