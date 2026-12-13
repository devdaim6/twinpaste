// Direct transfers: a file goes straight from the device that sent it to the device
// that asks for it, over a WebRTC data channel, and is never stored on the server.
// There's no size cap: the sender reads the file a chunk at a time and the receiver
// hands each chunk on as it arrives.
//
// The two devices find each other through the vault's WebSocket. The server relays
// their setup messages but can't read or alter them (see sealSignal in crypto.js),
// and the file travels as the same AES-GCM chunks the server path uses, so the
// receiver checks every byte against the vault key either way.
//
// If no device holding the file answers, or the two can't connect (some mobile and
// office networks block it), fetch() throws a DirectError.
import { sealSignal, openSignal, encryptChunk, decryptChunk } from './crypto.js';

const STUN = [{ urls: 'stun:stun.cloudflare.com:3478' }];
const SLICE = 64 * 1024; // data channel messages stay well under every browser's limit
const HIGH_WATER = 4 * 1024 * 1024;
const FIND_MS = 4000; // how long to wait for the device holding the file to answer
const CONNECT_MS = 15000; // and for the connection to open after that
const GATHER_MS = 2500;
const MAX_SEALED = 2 * 1024 * 1024;
const MAX_PARTS = 64; // a message travels in at most 64 pieces (~2.5 MB)
const PIECE = 40_000; // sealed and base64'd, this stays under the server's 64 KB frame limit
const BATCH_CHARS = MAX_PARTS * PIECE * 0.9;
const INBOX_MAX = 8; // big messages being reassembled at once
const SERVE_MAX = 3; // files we hand out at once
const FRESH_MS = 5 * 60 * 1000; // a sealed message older (or newer) than this is a replay
const SEEN_MAX = 5000;

// Text clips that travel only between devices. The app and the CLI both keep a history
// of these and swap it when they meet, so they share the wire format and the checks.

export const LOCAL_TTL_MS = 7 * 86400 * 1000; // they expire like server clips
export const LOCAL_SHARE_MAX = 100; // how many recent clips a device hands to one that catches up
export const LOCAL_KEEP_MAX = 200; // how many device-to-device clips a device keeps at most
export const GONE_MAX = 500; // tombstones accepted from one message
const MAX_TEXT_CHARS = 900_000;
const SKEW_MS = 86400 * 1000; // devices' clocks may disagree; anything further in the future is bogus
const EPOCH = Date.UTC(2020, 0, 1);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** What goes on the wire for a device-to-device clip. */
export const toWire = (c) => ({ id: c.id, created: c.created, expires: c.expires, pinned: !!c.pinned, pinAt: c.pinAt || 0, header: c.header });

/**
 * Anyone with the vault key can send these, so rebuild each clip from known fields with
 * sane values instead of trusting it: a date far in the future would break rendering,
 * a huge pin time would freeze a clip's pin state on every device. Returns null if unusable.
 */
export function cleanTextClip(c, now = Date.now()) {
  const h = c?.header;
  if (!c || typeof c !== 'object' || typeof c.id !== 'string' || !UUID.test(c.id)) return null;
  if (!h || typeof h !== 'object' || h.kind !== 'text' || typeof h.text !== 'string' || h.text.length > MAX_TEXT_CHARS) return null;
  if (h.from !== undefined && typeof h.from !== 'string') return null;
  if (h.once !== undefined && typeof h.once !== 'boolean') return null;
  const created = Number(c.created);
  if (!Number.isFinite(created) || created < EPOCH || created > now + SKEW_MS) return null;
  const pinned = c.pinned === true;
  const pinAt = Number.isFinite(c.pinAt) && c.pinAt >= 0 && c.pinAt <= now + SKEW_MS ? c.pinAt : 0;
  let expires = Number(c.expires);
  if (!Number.isFinite(expires)) return null;
  // Nobody can stretch a clip's life: at most a TTL after it was made or last (un)pinned.
  expires = Math.min(expires, Math.max(created, pinAt) + LOCAL_TTL_MS);
  const header = { v: 1, kind: 'text', text: h.text, direct: true };
  if (h.once) header.once = true;
  if (h.from !== undefined) header.from = h.from.slice(0, 60);
  if (Number.isFinite(h.at)) header.at = h.at;
  return { id: c.id, created, expires, pinned, pinAt, header };
}

export const validTextClip = (c) => cleanTextClip(c) !== null;

/** Tombstones from another device: [[clipId, keepUntil]], with sane ids and bounded times. */
export function cleanGone(list, now = Date.now()) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const entry of list.slice(0, GONE_MAX)) {
    if (!Array.isArray(entry) || typeof entry[0] !== 'string' || !UUID.test(entry[0])) continue;
    const until = Number(entry[1]);
    if (!Number.isFinite(until) || until <= now) continue;
    out.push([entry[0], Math.min(until, now + LOCAL_TTL_MS)]);
  }
  return out;
}

export class DirectError extends Error {
  /** kind: 'offline' (no other device online), 'no_holder' (nobody has it), 'connect' (couldn't connect) */
  constructor(kind, message, peer = null) {
    super(message);
    this.name = 'DirectError';
    this.kind = kind;
    this.peer = peer;
  }
}

export class Direct {
  /**
   * key:       () => Promise<CryptoKey>, the vault's AES key
   * send:      (message) => void, sends JSON over the vault WebSocket
   * hasFile:   (clipId) => { chunks } | null, a direct file this device holds
   * readChunk: (clipId, index) => Promise<Uint8Array>, plaintext part `index` of a held file
   * onRelay:   (clipId) => void, another device asks us to upload a held file to the server
   * ice:       () => Promise<RTCIceServer[]>, optional: STUN and TURN servers that replace the default STUN
   * onReady:   () => void, the socket (re)connected and we know who else is online
   * onMessage: (from, message) => void, any other sealed message (text clips, deletes…)
   */
  constructor({ key, send, hasFile, readChunk, onRelay, ice, onReady, onMessage }) {
    Object.assign(this, { key, send, hasFile, readChunk, onRelay, onReady, onMessage });
    this.ice = ice || (async () => []);
    this.inbox = new Map(); // message id -> pieces of a message too big for one
    this.seen = new Map(); // nonce -> when it stops mattering (replay protection)
    this.serving = 0;
    this.me = null;
    this.peers = new Set();
    this.sessions = new Map(); // session id -> { onDescription }
  }

  get supported() {
    return typeof RTCPeerConnection === 'function';
  }

  /** Is at least one other device connected right now? */
  get online() {
    return this.supported && !!this.me && this.peers.size > 0;
  }

  /** Feed every WebSocket message here. Returns true if it was only for direct transfers. */
  onSocket(msg) {
    if (msg.peer) {
      this.me = msg.peer;
      this.peers = new Set(msg.peers || []);
      this.onReady?.();
      return false; // it also carries the rev
    }
    if (msg.joined) { this.peers.add(msg.joined); return true; }
    if (msg.left) { this.peers.delete(msg.left); return true; }
    if (msg.sig && msg.from) { this.receive(msg.from, msg.to, msg.sig); return true; }
    return false;
  }

  /** The socket closed: peers are unknown until it reconnects. Running transfers carry on. */
  reset() {
    this.me = null;
    this.peers.clear();
  }

  async signal(to, message) {
    if (!this.me) return;
    // A timestamp and a nonce inside the sealed part: the server can't change them, so it
    // can't replay an old message to make a device resend its history or hand out a file.
    const stamped = { ...message, ts: Date.now(), n: crypto.randomUUID() };
    this.send({ to, sig: await sealSignal(await this.key(), this.me, to, stamped) });
  }

  /** Has this sealed message been seen before, or is it stale? */
  replayed(m) {
    const now = Date.now();
    if (!Number.isFinite(m.ts) || Math.abs(now - m.ts) > FRESH_MS || typeof m.n !== 'string') return true;
    if (this.seen.has(m.n)) return true;
    this.seen.set(m.n, now + 2 * FRESH_MS);
    if (this.seen.size > SEEN_MAX) {
      for (const [n, until] of this.seen) if (until < now || this.seen.size > SEEN_MAX) this.seen.delete(n);
    }
    return false;
  }

  /** Send clips (and tombstones) in batches small enough to arrive whole. */
  async share(to, items, gone = []) {
    let batch = [];
    let size = 0;
    let first = true;
    const flush = async () => {
      await this.post(to, { t: 'clips', items: batch, ...(first ? { gone } : {}) });
      first = false;
      batch = [];
      size = 0;
    };
    for (const item of items) {
      const n = JSON.stringify(item).length;
      if (n > BATCH_CHARS) continue; // can't travel this way at all
      if (size + n > BATCH_CHARS && batch.length) await flush();
      batch.push(item);
      size += n;
    }
    if (batch.length || first) await flush();
  }

  /** Send any message to one connection or to all ('*'), split into pieces if it's big. */
  async post(to, message) {
    if (!this.me || (to === '*' && !this.peers.size)) return;
    const text = JSON.stringify(message);
    if (text.length <= PIECE) return this.signal(to, message);
    const mid = crypto.randomUUID();
    const n = Math.ceil(text.length / PIECE);
    if (n > MAX_PARTS) throw new Error('That message is too big to send device to device.');
    for (let i = 0; i < n; i++) await this.signal(to, { t: 'part', mid, i, n, s: text.slice(i * PIECE, (i + 1) * PIECE) });
  }

  async receive(from, to, sig) {
    if (to !== '*' && to !== this.me) return;
    let m;
    try {
      m = await openSignal(await this.key(), from, to, sig);
    } catch {
      return; // not sealed with our vault key, or not meant for this connection
    }
    if (typeof m !== 'object' || !m || this.replayed(m)) return;
    if (m.t === 'part') return this.piece(from, to, m);
    if (m.t === 'want' && typeof m.clip === 'string' && typeof m.sid === 'string' && this.hasFile(m.clip)) this.serve(from, m);
    else if (m.t === 'relay' && typeof m.clip === 'string' && this.hasFile(m.clip)) this.onRelay?.(m.clip);
    else if ((m.t === 'offer' || m.t === 'answer') && typeof m.sdp === 'string') this.sessions.get(m.sid)?.onDescription(from, m);
    else this.onMessage?.(from, m);
  }

  /** Put a big message back together from its pieces. */
  piece(from, to, m) {
    if (typeof m.mid !== 'string' || !Number.isInteger(m.n) || m.n < 1 || m.n > MAX_PARTS || !Number.isInteger(m.i) ||
        m.i < 0 || m.i >= m.n || typeof m.s !== 'string' || m.s.length > PIECE) return;
    const key = `${from}/${m.mid}`;
    let box = this.inbox.get(key);
    if (!box) {
      if (this.inbox.size >= INBOX_MAX) return; // too many half-received messages: drop new ones
      box = { parts: new Array(m.n), got: 0, timer: setTimeout(() => this.inbox.delete(key), 60_000) };
      this.inbox.set(key, box);
    }
    if (box.parts.length !== m.n || box.parts[m.i] !== undefined) return;
    box.parts[m.i] = m.s;
    if (++box.got < m.n) return;
    clearTimeout(box.timer);
    this.inbox.delete(key);
    try {
      const whole = JSON.parse(box.parts.join(''));
      if (whole && typeof whole === 'object' && whole.t !== 'part') this.onMessage?.(from, whole);
    } catch { /* malformed */ }
  }

  /** STUN to find a direct route, plus the TURN relay when one is set up and allowed. */
  async servers() {
    try {
      const extra = (await this.ice()).filter(publicIceServer).slice(0, 8);
      return extra.length ? extra : STUN;
    } catch {
      return STUN;
    }
  }

  // Receiving

  /**
   * Fetch a direct file from whichever online device holds it. Each decrypted chunk
   * goes to `onChunk(index, bytes)` in order as it arrives, so nothing has to hold the
   * whole file. Resolves when the last chunk is in.
   */
  async fetch(clip, { onChunk, onProgress, onConnecting, signal } = {}) {
    if (!this.online) throw new DirectError('offline', 'No other device is online.');
    const h = clip.header;
    const key = await this.key();
    const sid = crypto.randomUUID();
    let holder = null;
    let pc = null;

    try {
      return await new Promise((resolve, reject) => {
        let got = 0;
        let bytes = 0;
        let current = null;
        let expect = 0; // chunks arrive in order: 0, 1, 2…
        let finished = false;
        let queue = Promise.resolve();
        const fail = (e) => { if (!finished) { finished = true; reject(e); } };
        const findTimer = setTimeout(() => fail(new DirectError('no_holder', 'No online device has this file.')), FIND_MS);
        let openTimer = 0;
        signal?.addEventListener('abort', () => fail(new DOMException('Cancelled', 'AbortError')), { once: true });

        const take = async (i, sealed) => {
          // The same check as the server path: wrong key, position or content fails here.
          const plain = await decryptChunk(key, clip.id, i, h.chunks, sealed);
          await onChunk?.(i, plain);
          got++;
          bytes += plain.length;
          onProgress?.(h.size ? Math.min(1, bytes / h.size) : 1);
        };

        this.sessions.set(sid, {
          onDescription: async (from, m) => {
            if (m.t !== 'offer' || holder) return;
            holder = from;
            clearTimeout(findTimer);
            onConnecting?.();
            openTimer = setTimeout(() => fail(new DirectError('connect', "Couldn't connect directly.", holder)), CONNECT_MS);
            pc = new RTCPeerConnection({ iceServers: await this.servers() });
            pc.onconnectionstatechange = () => {
              if (pc.connectionState === 'failed') fail(new DirectError('connect', "Couldn't connect directly.", holder));
            };
            pc.ondatachannel = ({ channel }) => {
              channel.binaryType = 'arraybuffer';
              channel.onopen = () => clearTimeout(openTimer);
              channel.onclose = () => { if (got < h.chunks) fail(new DirectError('connect', 'The connection dropped.', holder)); };
              channel.onmessage = ({ data }) => {
                if (finished) return;
                try {
                  if (typeof data === 'string') {
                    const f = JSON.parse(data);
                    if (f.error) return fail(new DirectError('no_holder', f.error));
                    if (current || f.i !== expect || f.i >= h.chunks || !Number.isInteger(f.len) || f.len < 28 || f.len > MAX_SEALED) {
                      return fail(new Error('Bad data from the other device.'));
                    }
                    expect++;
                    current = { i: f.i, buf: new Uint8Array(f.len), off: 0 };
                    return;
                  }
                  if (!current) return fail(new Error('Bad data from the other device.'));
                  const piece = new Uint8Array(data);
                  if (current.off + piece.length > current.buf.length) return fail(new Error('Bad data from the other device.'));
                  current.buf.set(piece, current.off);
                  current.off += piece.length;
                  if (current.off < current.buf.length) return;
                  const { i, buf } = current;
                  current = null;
                  // Chunks are handled one at a time, in order, even if writing them is slow.
                  queue = queue.then(() => take(i, buf)).then(() => {
                    if (got === h.chunks && !finished) {
                      finished = true;
                      try { channel.send(JSON.stringify({ done: true })); } catch { /* closing */ }
                      resolve();
                    }
                  }, fail);
                } catch (e) {
                  fail(e);
                }
              };
            };
            try {
              await pc.setRemoteDescription({ type: 'offer', sdp: m.sdp });
              await pc.setLocalDescription(await pc.createAnswer());
              await gathered(pc);
              await this.signal(holder, { t: 'answer', sid, sdp: pc.localDescription.sdp });
            } catch {
              fail(new DirectError('connect', "Couldn't connect directly.", holder));
            }
          },
        });
        this.signal('*', { t: 'want', clip: clip.id, sid }).catch(fail);
      });
    } finally {
      this.sessions.delete(sid);
      // Give the last "done" a moment to leave before closing.
      setTimeout(() => pc?.close(), 1000);
    }
  }

  // Sending

  /** Another device asked for a file we hold: connect to it and stream the encrypted chunks. */
  async serve(to, { clip: clipId, sid }) {
    if (this.sessions.has(sid) || this.serving >= SERVE_MAX) return;
    this.serving++;
    const key = await this.key();
    const pc = new RTCPeerConnection({ iceServers: await this.servers() });
    const channel = pc.createDataChannel('file', { ordered: true });
    channel.binaryType = 'arraybuffer';
    channel.bufferedAmountLowThreshold = HIGH_WATER / 4;
    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      this.serving--;
      this.sessions.delete(sid);
      pc.close();
    };
    const timer = setTimeout(close, CONNECT_MS + FIND_MS);
    this.sessions.set(sid, {
      onDescription: async (from, m) => {
        if (from !== to || m.t !== 'answer') return;
        try { await pc.setRemoteDescription({ type: 'answer', sdp: m.sdp }); } catch { close(); }
      },
    });
    channel.onmessage = ({ data }) => {
      try { if (typeof data === 'string' && JSON.parse(data).done) close(); } catch { /* ignore */ }
    };
    channel.onclose = close;
    channel.onopen = async () => {
      clearTimeout(timer);
      try {
        const info = this.hasFile(clipId);
        if (!info) return channel.send(JSON.stringify({ error: 'This file is no longer on the device that sent it.' }));
        const { chunks } = info;
        for (let i = 0; i < chunks; i++) {
          const sealed = await encryptChunk(key, clipId, i, chunks, await this.readChunk(clipId, i));
          if (channel.readyState !== 'open') return close();
          channel.send(JSON.stringify({ i, len: sealed.length }));
          for (let off = 0; off < sealed.length; off += SLICE) {
            if (channel.bufferedAmount > HIGH_WATER) await drained(channel);
            if (channel.readyState !== 'open') return close();
            channel.send(sealed.subarray(off, off + SLICE));
          }
        }
        setTimeout(close, 60_000); // normally the receiver's "done" closes it first
      } catch {
        close();
      }
    };
    try {
      await pc.setLocalDescription(await pc.createOffer());
      await gathered(pc);
      await this.signal(to, { t: 'offer', sid, sdp: pc.localDescription.sdp });
    } catch {
      close();
    }
  }
}

/**
 * The server hands out the STUN/TURN list, so only accept stun:/turn: addresses on
 * public hosts: a hostile server mustn't be able to aim connection checks at this
 * device's own network (localhost, 192.168.x.x and so on).
 */
function publicIceServer(s) {
  const urls = [].concat(s?.urls || []);
  if (!urls.length || urls.length > 8) return false;
  return urls.every((u) => {
    const m = /^(stun|turns?):([^:?/]+)/.exec(String(u));
    if (!m) return false;
    const host = m[2].replace(/^\[|\]$/g, '').toLowerCase();
    return !/^(localhost|.*\.local|.*\.internal|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::1$|fc|fd|fe80)/.test(host);
  });
}

/** Wait until the connection has found its network routes (or a moment has passed), so one message carries them all. */
function gathered(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    const t = setTimeout(resolve, GATHER_MS);
    pc.addEventListener('icegatheringstatechange', () => {
      if (pc.iceGatheringState === 'complete') { clearTimeout(t); resolve(); }
    });
  });
}

function drained(channel) {
  return new Promise((resolve) => {
    channel.addEventListener('bufferedamountlow', resolve, { once: true });
    channel.addEventListener('close', resolve, { once: true });
  });
}
