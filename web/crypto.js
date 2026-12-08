// All cryptography happens here, on the device. The server only ever receives
// `secret` (to address the vault) and opaque ciphertext.
//
//   vault key ──PBKDF2-SHA256(210k)──► 64 bytes ─┬─ [0..32)  AES-256-GCM key   (never leaves device)
//                                                └─ [32..64) vault secret      (sent; server stores SHA-256 of it)
//
// Works unchanged in browsers, the Android WebView and Node (tests, CLI): WebCrypto only.

const enc = new TextEncoder();
const dec = new TextDecoder();
const SALT = enc.encode('twinpaste/v1');
const ITERATIONS = 210_000;
const subtle = globalThis.crypto.subtle;

// Crockford base32: no I, L, O, U, so keys survive being read aloud / retyped.
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

// Vault key

export function generateVaultKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(24)); // 5 bits of each → 120 bits of entropy
  const chars = [...bytes].map((b) => ALPHABET[b & 31]).join('');
  return chars.match(/.{4}/g).join('-');
}

export function normalizeVaultKey(input) {
  return String(input)
    .toUpperCase()
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1')
    .replace(/[^0-9A-Z]/g, '');
}

export function formatVaultKey(input) {
  const n = normalizeVaultKey(input);
  return n.length === 24 ? n.match(/.{4}/g).join('-') : String(input).trim();
}

export async function deriveVault(vaultKey) {
  const norm = normalizeVaultKey(vaultKey);
  if (norm.length < 16) throw new Error('Vault key is too short (need at least 16 letters/digits).');
  const base = await subtle.importKey('raw', enc.encode(norm), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(
    await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: SALT, iterations: ITERATIONS }, base, 512)
  );
  return { aes: toB64(bits.slice(0, 32)), secret: toB64url(bits.slice(32)) };
}

export function importAesKey(aesB64) {
  return subtle.importKey('raw', fromB64(aesB64), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

// Clips
// A clip's envelope is a small JSON header (text, or a file's name/type/size/thumbnail).
// The additional data binds it to its clip id, so a server can't move a header onto
// another clip (say, to rename a file) without the decryption failing.

const clipAad = (clipId) => enc.encode(`twinpaste/v1/clip/${clipId}`);

export async function encryptClip(key, clipId, header) {
  return toB64(await seal(key, enc.encode(JSON.stringify(header)), clipAad(clipId)));
}

export async function decryptClip(key, clipId, ctB64) {
  return JSON.parse(dec.decode(await open(key, fromB64(ctB64), clipAad(clipId))));
}

// File chunks
// Files are split into chunks, each sealed on its own. The additional data ties a
// chunk to its clip, its position and the total count, so a server can't swap,
// reorder or drop chunks without the decryption failing.

const chunkAad = (clipId, index, count) => enc.encode(`twinpaste/v1/blob/${clipId}/${index}/${count}`);

export function encryptChunk(key, clipId, index, count, bytes) {
  return seal(key, bytes, chunkAad(clipId, index, count));
}

export function decryptChunk(key, clipId, index, count, data) {
  return open(key, data, chunkAad(clipId, index, count));
}

// Direct transfers. Devices that are online at the same time set up a WebRTC
// connection through the server. Those setup messages are sealed with the vault
// key and bound to the sending and receiving connection, so the server can neither
// read them (they carry network addresses) nor change or redirect them. That also
// protects the connection's DTLS fingerprint, so the server can't step in between.

const signalAad = (from, to) => enc.encode(`twinpaste/v1/signal/${from}/${to}`);

export async function sealSignal(key, from, to, message) {
  return toB64(await seal(key, enc.encode(JSON.stringify(message)), signalAad(from, to)));
}

export async function openSignal(key, from, to, sealed) {
  return JSON.parse(dec.decode(await open(key, fromB64(sealed), signalAad(from, to))));
}

/** AES-256-GCM with a fresh random 96-bit IV. Output: IV || ciphertext+tag. */
async function seal(key, plain, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plain));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return out;
}

async function open(key, data, aad) {
  if (data.length < 28) throw new Error('ciphertext too short');
  return new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12), additionalData: aad }, key, data.subarray(12))
  );
}

// Linking a new device
//
// The new device shows a QR code holding a one-time P-256 public key and a random
// channel id. A device that already has the vault key scans it, encrypts the key
// to that public key (ECDH → HKDF → AES-GCM) and drops the result on the channel.
// The QR travels screen-to-camera, so the server relaying the message can neither
// read the vault key nor substitute its own public key.

const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const LINK_INFO = enc.encode('twinpaste/link/v1');
const LINK_CODE = /^([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{87})$/;

export const isLinkCode = (code) => LINK_CODE.test(String(code));

/**
 * A short code derived from the new device's public key. Both screens show it, so the
 * person can check they're adding the device in front of them and not one an attacker
 * slipped them a link or QR code for.
 */
export async function linkFingerprint(code) {
  const m = LINK_CODE.exec(String(code));
  if (!m) throw new Error('Not a valid link code.');
  // 8 characters from the vault key alphabet, 5 bits each: 40 bits. Finding another key
  // pair with the same code takes about a trillion tries, far beyond the 5-minute window.
  const digest = new Uint8Array(await subtle.digest('SHA-256', fromB64url(m[2])));
  let bits = 0n;
  for (const b of digest.subarray(0, 5)) bits = (bits << 8n) | BigInt(b);
  let s = '';
  for (let i = 7; i >= 0; i--) s += ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  return `${s.slice(0, 4)} ${s.slice(4)}`;
}

/** New device: make an offer. `code` goes into the QR; keep the rest in memory. */
export async function createLinkOffer() {
  const pair = await subtle.generateKey(ECDH, false, ['deriveBits']);
  const publicRaw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  const channel = toB64url(crypto.getRandomValues(new Uint8Array(16)));
  return { channel, privateKey: pair.privateKey, publicRaw, code: `${channel}.${toB64url(publicRaw)}` };
}

/** Existing device: encrypt `payload` (e.g. { key }) so only the offering device can read it. */
export async function sealLink(code, payload) {
  const m = LINK_CODE.exec(String(code));
  if (!m) throw new Error('Not a valid link code.');
  const channel = m[1];
  const offerRaw = fromB64url(m[2]);
  const offerPublic = await subtle.importKey('raw', offerRaw, ECDH, false, []);
  const mine = await subtle.generateKey(ECDH, false, ['deriveBits']);
  const mineRaw = new Uint8Array(await subtle.exportKey('raw', mine.publicKey));
  const key = await linkKey(mine.privateKey, offerPublic, channel, offerRaw, mineRaw);
  const ct = await seal(key, enc.encode(JSON.stringify(payload)), linkAad(channel));
  return { channel, message: { epk: toB64url(mineRaw), ct: toB64(ct) } };
}

/** New device: open the message that arrived on its channel. */
export async function openLink(offer, message) {
  const theirRaw = fromB64url(message.epk);
  const theirPublic = await subtle.importKey('raw', theirRaw, ECDH, false, []);
  const key = await linkKey(offer.privateKey, theirPublic, offer.channel, offer.publicRaw, theirRaw);
  return JSON.parse(dec.decode(await open(key, fromB64(message.ct), linkAad(offer.channel))));
}

const linkAad = (channel) => enc.encode(`twinpaste/link/v1/${channel}`);

async function linkKey(privateKey, peerPublic, channel, offerRaw, answerRaw) {
  const shared = await subtle.deriveBits({ name: 'ECDH', public: peerPublic }, privateKey, 256);
  const material = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  // Both public keys go into the derivation, so the key is bound to this exact exchange.
  const info = new Uint8Array(LINK_INFO.length + offerRaw.length + answerRaw.length);
  info.set(LINK_INFO);
  info.set(offerRaw, LINK_INFO.length);
  info.set(answerRaw, LINK_INFO.length + offerRaw.length);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(channel), info },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// Base64 helpers
// Chunked so megabyte inputs don't blow the call stack.

export function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromB64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toB64url(bytes) {
  return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(s) {
  const b64 = String(s).replace(/-/g, '+').replace(/_/g, '/');
  return fromB64(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}
