// VaultClient: what a device uses to talk to a Twinpaste server.
//
// No DOM in here: the web app, the Android WebView, the tests and the CLI all use
// this same module, so the wire protocol lives in exactly one place. It encrypts
// before sending and decrypts after receiving; the server only handles ciphertext.
import {
  importAesKey, encryptClip, decryptClip, encryptChunk, decryptChunk, sealLink, openLink,
  normalizeVaultKey, formatVaultKey, isLinkCode,
} from './crypto.js';

const MIME = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/i;

export const CHUNK_BYTES = 1024 * 1024;
export const MAX_FILE_BYTES = 25 * CHUNK_BYTES;
export const MAX_DIRECT_BYTES = 64 * 1024 * CHUNK_BYTES; // 64 GB: direct transfers aren't stored, so only sanity applies
export const MAX_TEXT_BYTES = 900_000; // longer text travels as a .txt file instead
export const ONE_TIME_SECONDS = 600; // a one-time clip also self-destructs after 10 minutes
const PARALLEL = 4;

/** `status` 0 means the request never reached the server. `code` is the server's stable reason, if any. */
export class ApiError extends Error {
  constructor(status, message, code) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code || null;
  }
}

async function http(fetchImpl, url, init = {}) {
  let res;
  try {
    res = await fetchImpl(url, { cache: 'no-store', ...init });
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ApiError(0, "Can't reach the server.", 'network');
  }
  if (!res.ok) {
    let data = {};
    try { data = await res.json(); } catch { /* not JSON */ }
    throw new ApiError(res.status, data.error || `Server error (${res.status})`, data.code);
  }
  return res;
}

const defaultFetch = (...args) => globalThis.fetch(...args);
const trimBase = (base) => String(base || '').replace(/\/+$/, '');

/** Public: has this server been claimed by a vault yet, and what are its limits? */
export async function serverInfo(base = '', fetchImpl = defaultFetch) {
  return (await http(fetchImpl, trimBase(base) + '/api/server')).json();
}

// Pairing links
//
//   https://server/#k=XXXX-XXXX-…     shown by a device that is in the vault; carries the key
//   https://server/#link=<code>       shown by a NEW device; carries a one-time public key
//
// Both live in the URL fragment, which browsers never send to the server.

export function pairingLink(server, key) {
  return `${trimBase(server)}/#k=${formatVaultKey(key)}`;
}

export function linkRequestUrl(server, code) {
  return `${trimBase(server)}/#link=${code}`;
}

function fragmentParam(text, name) {
  try {
    const u = new URL(String(text).trim());
    const m = new RegExp(`(?:^#|&)${name}=([^&]+)`).exec(u.hash);
    return m ? { value: decodeURIComponent(m[1]), server: u.origin } : null;
  } catch {
    return null;
  }
}

/** Accepts a pairing link or a bare vault key. Returns { key, server } (server may be null) or null. */
export function parsePairing(text) {
  const raw = String(text || '').trim();
  const fromLink = fragmentParam(raw, 'k');
  let key = fromLink ? fromLink.value : null;
  if (!key && /^[0-9a-z\s-]+$/i.test(raw)) key = raw;
  if (!key || normalizeVaultKey(key).length < 16) return null;
  return { key: formatVaultKey(key), server: fromLink ? fromLink.server : null };
}

/** Accepts a "link this device" URL or a bare link code. Returns { code, server } or null. */
export function parseLinkRequest(text) {
  const raw = String(text || '').trim();
  const fromLink = fragmentParam(raw, 'link');
  const code = fromLink ? fromLink.value : raw;
  return isLinkCode(code) ? { code, server: fromLink ? fromLink.server : null } : null;
}

/** New device: check its channel once. Resolves to the decrypted payload, or null if nothing has arrived. */
export async function takeLink(base, offer, { fetch: fetchImpl = defaultFetch, signal } = {}) {
  const res = await http(fetchImpl, `${trimBase(base)}/api/link/${offer.channel}`, { signal });
  if (res.status === 204) return null;
  return openLink(offer, await res.json());
}

// The client

/**
 * A decrypted clip looks like:
 *   { id, created, expires, pinned, error: false,
 *     header: { v, kind: 'text', text, once?, from, at }
 *           | { v, kind: 'file', name, mime, size, chunks, thumb?, once?, from, at } }
 * A clip this device can't decrypt comes back as { …, header: null, error: true }.
 */
export class VaultClient {
  /** @param {{ base?: string, secret: string, aes: string, device?: string, fetch?: typeof fetch }} options */
  constructor({ base = '', secret, aes, device = '', fetch: fetchImpl } = {}) {
    if (!secret || !aes) throw new Error('VaultClient needs the derived vault credentials.');
    this.base = trimBase(base);
    this.secret = secret;
    this.aes = aes;
    this.device = device;
    this.fetch = fetchImpl || defaultFetch;
    this.keyPromise = null;
    this.waiting = new Map(); // clip id → downloads waiting for more of it to upload
  }

  key() {
    return (this.keyPromise ||= importAesKey(this.aes));
  }

  async request(path, { method = 'GET', json, body, signal } = {}) {
    const headers = { Authorization: `Vault ${this.secret}` };
    if (json !== undefined) headers['Content-Type'] = 'application/json';
    else if (body !== undefined) headers['Content-Type'] = 'application/octet-stream';
    return http(this.fetch, this.base + path, {
      method,
      headers,
      body: json !== undefined ? JSON.stringify(json) : body,
      signal,
    });
  }

  async json(path, options) {
    return (await this.request(path, options)).json();
  }

  // Vault lifecycle

  /** Create the vault on the server (no-op if it exists). Throws code 'server_full' on a claimed server. */
  createVault() {
    return this.json('/api/vault', { method: 'POST' });
  }

  /** { clips, bytes, pinned, devices, limits }. Throws code 'no_vault' if the server doesn't know this key. */
  vaultInfo() {
    return this.json('/api/vault');
  }

  async exists() {
    try {
      await this.vaultInfo();
      return true;
    } catch (e) {
      if (e.code === 'no_vault') return false;
      throw e;
    }
  }

  /** Delete the vault and everything in it, for every device. */
  deleteVault() {
    return this.json('/api/vault', { method: 'DELETE' });
  }

  // Clips

  /**
   * Fetch what changed since `rev`. `index` lists every live clip (id → { pinned, expires }):
   * anything you hold that isn't in it has been deleted or has expired.
   */
  async list(rev = 0) {
    const data = await this.json(`/api/clips?rev=${rev}`);
    const key = await this.key();
    const clips = await Promise.all(data.clips.map((record) => openRecord(key, record)));
    const index = new Map(data.index.map(([id, pinned, expires]) => [id, { pinned: !!pinned, expires }]));
    return { rev: data.rev, now: data.now, index, clips };
  }

  async sendText(text, { once = false } = {}) {
    if (typeof text !== 'string' || !text.trim()) throw new Error('Nothing to send.');
    const bytes = new TextEncoder().encode(text);
    if (bytes.length > MAX_TEXT_BYTES) {
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      return this.sendFile({ name: `text-${stamp}.txt`, mime: 'text/plain', bytes }, { once });
    }
    return this.post({ kind: 'text', text }, { once });
  }

  /**
   * Upload a file in encrypted chunks.
   *
   * The clip is published first, so other devices see it at once and can download
   * chunks while the rest are still uploading. Pass the source as `bytes` or as a
   * `blob` (a File), which is read one chunk at a time instead of all at once.
   *
   * Resuming: pass the `id` of an upload that was interrupted (and the same file).
   * Chunks the server already has are skipped. Network drops are waited out, not
   * fatal. Aborting `signal` cancels the upload and removes the clip everywhere.
   */
  async sendFile({ name, mime, bytes, blob, thumb }, { once = false, onProgress, onPublished, signal, id: resumeId } = {}) {
    if (bytes && !(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
    const size = bytes ? bytes.length : blob.size;
    if (size > MAX_FILE_BYTES) {
      throw new ApiError(413, `Files can be up to ${MAX_FILE_BYTES / CHUNK_BYTES} MB.`, 'too_large');
    }
    const key = await this.key();
    const id = resumeId || crypto.randomUUID();
    const count = Math.max(1, Math.ceil(size / CHUNK_BYTES));
    const header = { kind: 'file', name: cleanName(name), mime: mime || 'application/octet-stream', size, chunks: count };
    if (thumb) header.thumb = thumb;
    const read = async (i) => (bytes
      ? bytes.subarray(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES)
      : new Uint8Array(await blob.slice(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES).arrayBuffer()));

    let clip = null;
    let streaming = true;
    try {
      if (!resumeId) {
        try {
          clip = await this.post(header, { once, id, chunks: count, streaming: true });
          if (onPublished) onPublished(clip);
        } catch (e) {
          if (e.code !== 'incomplete') throw e;
          streaming = false; // a server from before streaming: upload first, publish after
        }
      }
      const done = new Set(resumeId ? await this.storedChunks(id, signal) : []);
      let sent = [...done].reduce((n, i) => n + Math.min(CHUNK_BYTES, size - i * CHUNK_BYTES), 0);
      if (onProgress) onProgress(size ? sent / size : 0);
      const todo = Array.from({ length: count }, (_, i) => i).filter((i) => !done.has(i));
      await pool(todo.length, PARALLEL, async (n) => {
        const i = todo[n];
        const part = await read(i);
        const sealed = await encryptChunk(key, id, i, count, part);
        await retry(() => this.request(`/api/blobs/${id}/${i}`, { method: 'PUT', body: sealed, signal }), signal);
        sent += part.length;
        if (onProgress) onProgress(size ? sent / size : 1);
      });
      if (!streaming) return await this.post(header, { once, id, chunks: count });
      await retry(() => this.json(`/api/clips/${id}`, { method: 'PATCH', json: { done: true }, signal }), signal);
      return clip || { id, pinned: false, header: { v: 1, ...header, from: this.device }, error: false };
    } catch (e) {
      // Cancelled, or refused for good: take it down everywhere. A dropped network
      // never lands here (retry() waits it out), so a resumable upload is kept.
      if (streaming && (clip || resumeId)) this.request(`/api/clips/${id}`, { method: 'DELETE' }).catch(() => {});
      else this.request(`/api/blobs/${id}`, { method: 'DELETE' }).catch(() => {});
      throw e;
    }
  }

  /**
   * Announce a file that will travel directly between devices: the server gets only
   * the encrypted header (with `direct: true`), and the file stays on this device.
   */
  offerFile({ name, mime, size, thumb }, { once = false } = {}) {
    const chunks = Math.max(1, Math.ceil(size / CHUNK_BYTES));
    const header = { kind: 'file', name: cleanName(name), mime: mime || 'application/octet-stream', size, chunks, direct: true };
    if (thumb) header.thumb = thumb;
    return this.post(header, { once, offered: true });
  }

  /** Ask the device holding a direct file to upload it to the server, whenever it's next online. */
  want(id) {
    return this.json(`/api/clips/${id}`, { method: 'PATCH', json: { want: true } });
  }

  /** As the holder of a direct file: turn it into a normal upload (then sendFile with its id). */
  relay(id, chunks) {
    return this.json(`/api/clips/${id}`, { method: 'PATCH', json: { relay: chunks } });
  }

  /** STUN/TURN servers for direct transfers, if the server has a TURN relay set up; [] otherwise. */
  async iceServers() {
    try {
      const { iceServers } = await this.json('/api/turn');
      return Array.isArray(iceServers) ? iceServers : [];
    } catch {
      return [];
    }
  }

  /** Indexes of the chunks the server holds for a clip (to resume a transfer). */
  async storedChunks(id, signal) {
    return (await retry(() => this.json(`/api/blobs/${id}`, { signal }), signal)).have;
  }

  /** The app calls this for each `{ up, have }` socket message, so waiting downloads wake up straight away. */
  uploadProgress(id) {
    const waiting = this.waiting.get(id);
    if (!waiting) return;
    this.waiting.delete(id);
    for (const wake of waiting) wake();
  }

  /** Resolves when more of `id` has uploaded, or after a few seconds anyway. */
  waitForUpload(id, signal) {
    return new Promise((resolve, reject) => {
      if (!this.waiting.has(id)) this.waiting.set(id, new Set());
      const set = this.waiting.get(id);
      const done = () => { clearTimeout(timer); set.delete(done); signal?.removeEventListener('abort', stop); resolve(); };
      const stop = () => { done(); reject(abortError()); };
      const timer = setTimeout(done, 4000);
      set.add(done);
      signal?.addEventListener('abort', stop, { once: true });
    });
  }

  async post(header, { once = false, id = crypto.randomUUID(), chunks = 0, streaming = false, offered = false } = {}) {
    const full = { v: 1, ...header, ...(once ? { once: true } : {}), from: this.device, at: Date.now() };
    const ct = await encryptClip(await this.key(), id, full);
    const body = { id, ct };
    if (chunks) body.chunks = chunks;
    if (streaming) body.streaming = true;
    if (offered) body.offered = true;
    if (once) body.ttl = ONE_TIME_SECONDS;
    const r = await this.json('/api/clips', { method: 'POST', json: body });
    return { id: r.id, created: r.created, expires: r.expires, pinned: false, header: full, error: false, uploading: streaming, have: 0 };
  }

  /**
   * Download and decrypt a file clip's bytes.
   *
   * Works while the file is still uploading: missing parts are waited for. Network
   * drops are waited out. Pass `store` ({ get(i), put(i, sealed) }) to keep the
   * encrypted chunks somewhere, so a later attempt only fetches what's missing.
   */
  async download(clip, { onProgress, signal, store } = {}) {
    const h = clip && clip.header;
    if (!h || h.kind !== 'file') throw new Error('Not a file clip.');
    const key = await this.key();
    const parts = new Array(h.chunks);
    let got = 0;
    const fetchChunk = async (i) => {
      for (;;) {
        try {
          const res = await retry(() => this.request(`/api/blobs/${clip.id}/${i}`, { signal }), signal);
          return new Uint8Array(await res.arrayBuffer());
        } catch (e) {
          if (e.code === 'not_yet') { await this.waitForUpload(clip.id, signal); continue; }
          if (e.status === 404 && clip.uploading) throw new Error('The sender cancelled this file.');
          throw e;
        }
      }
    };
    await pool(h.chunks, PARALLEL, async (i) => {
      let sealed = store ? await store.get(i) : undefined;
      if (!sealed) {
        sealed = await fetchChunk(i);
        if (store) await store.put(i, sealed);
      }
      parts[i] = await decryptChunk(key, clip.id, i, h.chunks, sealed);
      got += parts[i].length;
      if (onProgress) onProgress(h.size ? Math.min(1, got / h.size) : 1);
    });
    const total = parts.reduce((n, p) => n + p.length, 0);
    if (total !== h.size) throw new Error('This file is incomplete or damaged.');
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.length;
    }
    return out;
  }

  remove(id) {
    return this.json(`/api/clips/${id}`, { method: 'DELETE' });
  }

  /** Delete every clip in the vault (the vault itself stays). */
  wipe() {
    return this.json('/api/clips', { method: 'DELETE' });
  }

  /** Pinned clips don't expire. Resolves to { pinned, expires }. */
  pin(id, pinned) {
    return this.json(`/api/clips/${id}`, { method: 'PATCH', json: { pinned: !!pinned } });
  }

  // Live updates

  /**
   * A WebSocket that receives `{"rev":N}` whenever the vault changes (call list() then).
   * Send the text 'ping' to keep it alive; the server answers 'pong'.
   */
  socket() {
    const origin = this.base || (typeof location !== 'undefined' ? location.origin : '');
    return new WebSocket(origin.replace(/^http/, 'ws') + '/api/ws', ['twinpaste', this.secret]);
  }

  // Linking a new device

  /** Answer a new device's link request (the code from its QR) by sending it `payload`, e.g. { key }. */
  async answerLink(code, payload) {
    const { channel, message } = await sealLink(code, payload);
    await this.request(`/api/link/${channel}`, { method: 'POST', json: message });
  }
}

async function openRecord(key, record) {
  const clip = {
    id: record.id,
    created: record.created,
    expires: record.expires,
    pinned: !!record.pinned,
    header: null,
    error: false,
    uploading: !!record.uploading,
    have: Number(record.have) || 0,
    stored: Number(record.chunks) > 0, // the server has (or is receiving) the file's chunks
    wanted: !!record.wanted,
  };
  try {
    const header = await decryptClip(key, record.id, record.ct);
    if (!validHeader(header)) throw new Error('unrecognised clip');
    if (header.kind === 'file') {
      // Anyone with the key can write a clip: never trust a received name or type as-is.
      header.name = cleanName(header.name);
      if (typeof header.mime !== 'string' || !MIME.test(header.mime)) header.mime = 'application/octet-stream';
    }
    if (typeof header.from === 'string') header.from = header.from.slice(0, 60);
    clip.header = header;
  } catch {
    clip.error = true;
  }
  return clip;
}

// Anyone holding the vault key can write a clip, so don't trust its shape blindly.
function validHeader(h) {
  if (!h || typeof h !== 'object') return false;
  if (h.from !== undefined && typeof h.from !== 'string') return false;
  if (h.kind === 'text') return typeof h.text === 'string';
  if (h.kind === 'file') {
    return (
      typeof h.name === 'string' &&
      (h.direct === undefined || h.direct === true) &&
      Number.isInteger(h.size) && h.size >= 0 && h.size <= (h.direct ? MAX_DIRECT_BYTES : MAX_FILE_BYTES) &&
      Number.isInteger(h.chunks) && h.chunks === Math.max(1, Math.ceil(h.size / CHUNK_BYTES)) &&
      (h.thumb === undefined || (typeof h.thumb === 'string' && /^data:image\/(jpeg|png|webp);base64,/.test(h.thumb)))
    );
  }
  return false;
}

function cleanName(name) {
  // eslint-disable-next-line no-control-regex
  return String(name || 'file').replace(/[\\/\u0000-\u001f]/g, '_').slice(0, 200) || 'file';
}

/** Run task(0..count-1) with at most `width` in flight; stops handing out work after the first failure. */
async function pool(count, width, task) {
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (next < count && !failed) {
      const i = next++;
      try {
        await task(i);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, count) }, worker));
}

/**
 * Retry what can recover. A lost connection is waited out for as long as it takes
 * (until `signal` aborts), so a transfer resumes when the network is back. Server
 * errors and "busy" get a few tries; anything else fails straight away.
 */
async function retry(fn, signal, attempts = 5) {
  for (let n = 1; ; n++) {
    if (signal?.aborted) throw abortError();
    try {
      return await fn();
    } catch (e) {
      if (signal?.aborted) throw abortError();
      const offline = e instanceof ApiError && e.status === 0;
      const busy = e instanceof ApiError && (e.status >= 500 || e.status === 429);
      if (!offline && (!busy || n >= attempts)) throw e;
      await sleep(Math.min(15_000, 400 * 2 ** Math.min(n, 6)), signal);
    }
  }
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => { signal?.removeEventListener('abort', stop); resolve(); }, ms);
    const stop = () => { clearTimeout(t); reject(abortError()); };
    signal?.addEventListener('abort', stop, { once: true });
  });
}

function abortError() {
  return new DOMException('Cancelled', 'AbortError');
}
