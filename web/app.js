import {
  generateVaultKey, normalizeVaultKey, formatVaultKey, deriveVault, createLinkOffer, linkFingerprint, toB64, fromB64,
  encryptClip, decryptClip,
} from './crypto.js';
import {
  VaultClient, serverInfo, pairingLink, linkRequestUrl, parsePairing, parseLinkRequest, takeLink, MAX_FILE_BYTES, CHUNK_BYTES,
  MAX_TEXT_BYTES, ONE_TIME_SECONDS,
} from './vault-client.js';
import qrcode from './vendor/qrcode.mjs';
import {
  pendingUploads, heldFiles, localClips, tombstones, chunkStore, forgetChunks, keepChunksFor, clearTransfers,
} from './transfers.js';
import {
  Direct, DirectError, toWire, cleanTextClip, cleanGone, LOCAL_TTL_MS, LOCAL_SHARE_MAX, LOCAL_KEEP_MAX,
} from './direct.js';

const $ = (id) => document.getElementById(id);
const STORE = 'twinpaste';
const POLL_LIVE_MS = 60_000; // safety net while the WebSocket is up
const POLL_FALLBACK_MS = 4_000; // while it's down
const PING_MS = 25_000;

// Present only inside the Android app (see MainActivity.java).
const bridge = window.AndroidBridge || null;
// Present only inside the desktop tray app (see desktop/preload.js).
const desktop = window.TwinpasteDesktop || null;
// The desktop app bundles this page (it never runs code from the server) and tells it
// which server to talk to.
const fixedServer = typeof desktop?.server === 'string' && /^https?:\/\//.test(desktop.server)
  ? desktop.server.replace(/\/+$/, '') : null;

let cfg = loadCfg(); // { key, aes, secret, device, server? }
let client = null;
const clips = new Map(); // id -> clip from VaultClient (+ bytes/url/revealed, local only)
let rev = 0;
let loaded = false;
let query = '';
let syncing = null;
let resync = false;
let socket = null;
let live = false;
let socketFails = 0;
let socketTimer = 0;
let pingTimer = 0;
let pollTimer = 0;
let uploads = Promise.resolve();
let upload = null; // the file being sent now: { id, name, controller }
const downloads = new Map(); // clip id -> { controller, p, state, promise }
let direct = null; // device-to-device transfers (direct.js)
const held = new Map(); // direct files this device sent: id -> { blob, name, mime, chunks, thumb }
const relaying = new Set();
let ice = null; // { at, servers }: STUN/TURN from the server, refreshed every few hours
const gone = new Map(); // deleted device-to-device clips: id -> keep the tombstone until
const HELD_PERSIST_MAX = 64 * 1024 * 1024; // bigger files are offered only while this page stays open
let newKey = '';
let offer = null; // pending "show a code" link offer on the setup screen

// Storage

function loadCfg() {
  try {
    const c = JSON.parse(localStorage.getItem(STORE));
    return c && c.aes && c.secret ? c : null;
  } catch {
    return null;
  }
}

function saveCfg() {
  localStorage.setItem(STORE, JSON.stringify(cfg));
}

/** Where the API lives: same origin on the web, the configured server inside the Android app. */
function apiBase() {
  return bridge ? (cfg?.server || '') : (fixedServer || '');
}

/** The address other devices should open (used in pairing QR codes). */
function publicBase() {
  return bridge ? cfg?.server || '' : (fixedServer || location.origin);
}

// Sync

function sync() {
  if (!client) return Promise.resolve();
  if (syncing) {
    resync = true;
    return syncing;
  }
  syncing = (async () => {
    try {
      const data = await client.list(rev);
      if (data.rev < rev) clearClips(); // the vault was reset elsewhere
      const fresh = [];
      for (const c of data.clips) {
        const old = clips.get(c.id);
        clips.set(c.id, old ? { ...old, ...c } : c);
        if (!old) fresh.push(c.id);
      }
      for (const [id, c] of clips) {
        const meta = data.index.get(id);
        if (c.local) { // lives only on devices, not on the server
          if (!c.pinned && c.expires <= Date.now()) {
            dropClip(id);
            localClips.remove(id);
          }
          continue;
        }
        if (!meta) dropClip(id);
        else Object.assign(c, meta);
      }
      const missing = [...data.index.keys()].some((id) => !clips.has(id));
      rev = missing ? 0 : data.rev;
      if (missing) resync = true;
      const first = !loaded;
      loaded = true;
      render(first ? [] : fresh);
      if (!first) announce(fresh);
      serveRequests();
      if (!first) prefetchDirect(fresh);
      setStatus();
    } catch (e) {
      if (e.code === 'no_vault') return vaultGone('This vault no longer exists on the server.');
      setStatus(e.status === 0 ? 'Offline' : 'Sync failed');
    } finally {
      syncing = null;
      if (resync) {
        resync = false;
        sync();
      }
      schedulePoll();
    }
  })();
  return syncing;
}

function schedulePoll() {
  clearTimeout(pollTimer);
  if (!client || document.hidden) return;
  pollTimer = setTimeout(sync, live ? POLL_LIVE_MS : POLL_FALLBACK_MS);
}

function connect() {
  if (!client || socket || document.hidden) return;
  let ws;
  try {
    ws = client.socket();
  } catch {
    return scheduleReconnect();
  }
  socket = ws;
  ws.onopen = () => {
    socketFails = 0;
    live = true;
    setStatus();
    clearInterval(pingTimer);
    pingTimer = setInterval(() => ws.readyState === 1 && ws.send('ping'), PING_MS);
    schedulePoll();
  };
  ws.onmessage = (e) => {
    if (e.data === 'pong') return;
    try {
      const msg = JSON.parse(e.data);
      if (direct?.onSocket(msg)) return;
      if (msg.up) {
        // A file somebody is sending has grown: wake downloads waiting for it, update its progress.
        client.uploadProgress(msg.up);
        const c = clips.get(msg.up);
        if (c?.uploading) {
          c.have = msg.have;
          paintProgress(c);
        }
        return;
      }
      if (msg.rev !== rev) sync();
    } catch { /* ignore */ }
  };
  ws.onclose = (e) => {
    clearInterval(pingTimer);
    if (socket !== ws) return;
    direct?.reset();
    socket = null;
    live = false;
    if (e.code === 4001) return vaultGone('This vault was deleted.');
    setStatus();
    schedulePoll();
    scheduleReconnect();
  };
}

function scheduleReconnect() {
  clearTimeout(socketTimer);
  if (!client || document.hidden) return;
  socketTimer = setTimeout(connect, Math.min(30_000, 1000 * 2 ** socketFails++));
}

function disconnect() {
  clearTimeout(socketTimer);
  clearTimeout(pollTimer);
  clearInterval(pingTimer);
  if (socket) {
    const ws = socket;
    socket = null;
    live = false;
    ws.close();
  }
}

function setStatus(problem) {
  const s = $('status');
  if (problem) {
    s.dataset.state = 'error';
    s.lastElementChild.textContent = problem;
  } else {
    s.dataset.state = live ? 'ok' : 'idle';
    s.lastElementChild.textContent = live ? 'Live' : 'Synced';
  }
}

function clearClips() {
  for (const id of [...clips.keys()]) dropClip(id);
}

function dropClip(id) {
  const c = clips.get(id);
  if (c?.url) URL.revokeObjectURL(c.url);
  clips.delete(id);
  forgetChunks(id);
  dropHeld(id);
}

function dropHeld(id) {
  if (held.delete(id)) heldFiles.remove(id);
}

// Send

function takeOnce() {
  const box = $('once');
  const once = box.checked;
  box.checked = false;
  return once;
}

function addLocal(clip, bytes) {
  clips.set(clip.id, bytes ? { ...clip, bytes } : clip);
  render();
}

/** Tell the desktop tray app about new text clips from other devices (it may put them on the clipboard). */
function announce(ids) {
  if (!desktop) return;
  // Only something sent just now, and only the newest: catching up on a day of clips
  // shouldn't flood the clipboard and notifications.
  const recent = Date.now() - 60_000;
  const c = ids.map((id) => clips.get(id))
    .filter((x) => x && !x.error && x.header.kind === 'text' && x.header.from !== cfg?.device && x.created > recent)
    .sort((a, b) => b.created - a.created)[0];
  if (c) desktop.incoming({ id: c.id, text: c.header.text, from: c.header.from || '', once: !!c.header.once });
}

// The desktop app calls these when you copy something, or press its shortcuts.
if (desktop) {
  window.twinpasteSend = (text) => (client ? sendText(String(text), { once: false }) : false);
  window.twinpasteLatest = () => {
    const c = [...clips.values()].filter((x) => !x.error && x.header.kind === 'text' && !x.header.once)
      .sort((a, b) => b.created - a.created)[0];
    return c ? { text: c.header.text, from: c.header.from || '' } : null;
  };
}

async function sendText(text, { once = takeOnce() } = {}) {
  if (!text || !text.trim()) return false;
  if (!cfg.relay) return sendTextDirect(text, once);
  setBusy(true);
  try {
    addLocal(await client.sendText(text, { once }));
    return true;
  } catch (e) {
    toast('Send failed: ' + e.message);
    return false;
  } finally {
    setBusy(false);
  }
}

// Device-to-device text
//
// With server storage off, a text clip goes from device to device as a sealed message
// through the vault's WebSocket, which passes it on without keeping it. Every device
// keeps its own copy (sealed with the vault key), and devices that come online catch
// up from whichever devices are online with them. Deletes and pins travel the same way.

async function sendTextDirect(text, once) {
  if (new TextEncoder().encode(text).length > MAX_TEXT_BYTES) {
    toast('That text is too long to send as a clip. Save it as a file and attach it instead.');
    return false;
  }
  const now = Date.now();
  const c = {
    id: crypto.randomUUID(),
    created: now,
    expires: now + (once ? ONE_TIME_SECONDS * 1000 : LOCAL_TTL_MS),
    pinned: false,
    pinAt: 0,
    header: { v: 1, kind: 'text', text, direct: true, ...(once ? { once: true } : {}), from: cfg.device, at: now },
    error: false,
    local: true,
  };
  clips.set(c.id, c);
  render();
  await keepLocal(c);
  await direct?.share('*', [toWire(c)]);
  if (!direct?.online) toast('Saved here. It reaches your other devices when one has Twinpaste open at the same time.');
  return true;
}

async function keepLocal(c) {
  const ct = await encryptClip(await client.key(), c.id, c.header);
  await localClips.put({ id: c.id, ct, created: c.created, expires: c.expires, pinned: c.pinned, pinAt: c.pinAt || 0 });
}

/** This device's device-to-device clips and tombstones, from IndexedDB. */
async function loadLocal() {
  const key = await client.key();
  const now = Date.now();
  gone.clear();
  for (const t of await tombstones.all()) {
    if (t.until > now) gone.set(t.id, t.until);
    else tombstones.remove(t.id);
  }
  for (const r of await localClips.all()) {
    if ((!r.pinned && r.expires <= now) || gone.has(r.id)) {
      localClips.remove(r.id);
      continue;
    }
    try {
      const c = cleanTextClip({ ...r, header: await decryptClip(key, r.id, r.ct) }, now);
      if (c) clips.set(c.id, { ...c, error: false, local: true });
      else localClips.remove(r.id); // stored by an older version without these checks
    } catch { /* not readable with this key: skip */ }
  }
  trimLocal();
}

/** Keep at most LOCAL_KEEP_MAX device-to-device clips: drop the oldest unpinned ones first. */
function trimLocal() {
  const local = [...clips.values()].filter((c) => c.local).sort((a, b) => (a.pinned - b.pinned) || (a.created - b.created));
  for (const c of local.slice(0, Math.max(0, local.length - LOCAL_KEEP_MAX))) {
    dropClip(c.id);
    localClips.remove(c.id);
  }
}

const syncAnswered = new Map(); // peer -> when we last sent it our history

/** Messages from other online devices: new clips, deletes, and "catch me up". */
async function onDirectMessage(from, m) {
  const now = Date.now();
  if (m.t === 'sync') {
    // Answer each device at most every 30 seconds: catching up is cheap to ask for, not to answer.
    if (now - (syncAnswered.get(from) || 0) < 30_000) return;
    syncAnswered.set(from, now);
    const items = [...clips.values()]
      .filter((c) => c.local && (c.pinned || c.expires > now))
      .sort((a, b) => b.created - a.created)
      .slice(0, LOCAL_SHARE_MAX)
      .map(toWire);
    return direct.share(from, items, [...gone]);
  }
  const tombs = m.t === 'gone' ? cleanGone([[m.id, m.until]], now) : m.t === 'clips' ? cleanGone(m.gone, now) : [];
  for (const [id, until] of tombs) forgetLocal(id, until, { tell: false });
  if (m.t !== 'clips' || !Array.isArray(m.items)) return render();
  const fresh = [];
  for (const raw of m.items.slice(0, LOCAL_SHARE_MAX)) {
    const item = cleanTextClip(raw, now);
    if (!item || gone.has(item.id)) continue;
    const mine = clips.get(item.id);
    if (mine) {
      // A newer pin change wins, but it can never shorten a clip's life (no deleting by "expiring" it).
      if (!mine.local || item.pinAt <= (mine.pinAt || 0)) continue;
      Object.assign(mine, { pinned: item.pinned, pinAt: item.pinAt, expires: Math.max(mine.expires, item.expires) });
      await keepLocal(mine);
      continue;
    }
    if (!item.pinned && item.expires <= now) continue;
    clips.set(item.id, { ...item, error: false, local: true });
    fresh.push(item.id);
    await keepLocal(item);
  }
  trimLocal();
  render(fresh);
  announce(fresh);
}

/** Delete a device-to-device clip here, remember it's gone, and (by default) tell the other devices. */
function forgetLocal(id, until = Date.now() + LOCAL_TTL_MS, { tell = true } = {}) {
  // A tombstone can be extended but never shortened, so nobody can pre-empt a real delete.
  if (!(gone.get(id) >= until)) {
    gone.set(id, until);
    tombstones.put({ id, until });
  }
  if (clips.get(id)?.local) dropClip(id);
  localClips.remove(id);
  if (tell) direct?.post('*', { t: 'gone', id, until });
}

/** Uploads run one after another; each shows progress in the composer. */
function sendFiles(files, { once = takeOnce() } = {}) {
  const list = [...files];
  const run = async () => {
    for (const f of list) await sendBlob(f, f.name, f.type, { once });
  };
  uploads = uploads.then(run, run);
  return uploads;
}

function sendBytes(name, mime, bytes, { once = false } = {}) {
  return sendBlob(new Blob([bytes], { type: mime }), name, mime, { once });
}

/**
 * Send one file. The clip appears on every device straight away and fills in as it
 * uploads. The file is read a chunk at a time and kept in IndexedDB until it's done,
 * so a reload or a dropped connection resumes instead of starting over.
 */
async function sendBlob(blob, name, mime, { once = false, resume = null } = {}) {
  if (!resume) {
    // Straight to the other device when one is online: nothing is stored on the server.
    if (direct?.online) return sendDirect(blob, name, mime, { once });
    const why = !direct?.supported ? "This browser can't send files directly"
      : 'None of your other devices has Twinpaste open right now';
    if (blob.size > MAX_FILE_BYTES) {
      toast(`${why}. Files over ${fmtSize(MAX_FILE_BYTES)} only go directly, so open Twinpaste on the other device first.`);
      return false;
    }
    if (!cfg.relay) {
      toast(`${why}. Open it there and send again, or allow server storage in Settings.`);
      return false;
    }
  }
  if (blob.size > MAX_FILE_BYTES) {
    toast(`${name} is ${fmtSize(blob.size)}. Files stored on the server can be up to ${fmtSize(MAX_FILE_BYTES)}.`);
    return false;
  }
  if (resume) pendingUploads.put({ id: resume.id, blob, name, mime, once, thumb: resume.thumb, at: Date.now() });
  const mine = { id: resume?.id || null, name, controller: new AbortController(), p: 0 };
  upload = mine;
  showUpload();
  try {
    const thumb = resume ? resume.thumb : await makeThumb(blob);
    const sent = await client.sendFile({ name, mime, blob, thumb }, {
      once,
      id: resume?.id,
      signal: mine.controller.signal,
      onPublished: (c) => {
        mine.id = c.id;
        addLocal({ ...c, source: blob });
        pendingUploads.put({ id: c.id, blob, name, mime, once, thumb, at: Date.now() });
      },
      onProgress: (p) => {
        mine.p = p;
        showUpload();
        const c = clips.get(mine.id);
        if (c) {
          c.progress = p;
          paintProgress(c);
        }
      },
    });
    const c = clips.get(sent.id);
    if (c) Object.assign(c, { uploading: false, source: blob });
    else clips.set(sent.id, { ...sent, uploading: false, source: blob });
    render();
    return true;
  } catch (e) {
    toast(e.name === 'AbortError' ? `Stopped sending ${name}`
      : e.status === 404 ? `${name} was deleted on another device`
      : `Couldn't send ${name}: ${e.message}`);
    if (mine.id) {
      dropClip(mine.id);
      render();
    }
    return false;
  } finally {
    if (mine.id) pendingUploads.remove(mine.id);
    if (upload === mine) upload = null;
    $('upload').hidden = true;
  }
}

function showUpload() {
  if (!upload) return;
  const pct = Math.round(upload.p * 100);
  $('upload').hidden = false;
  $('upload-bar').style.transform = `scaleX(${upload.p})`;
  $('upload-label').textContent = navigator.onLine
    ? `Encrypting and sending ${upload.name}… ${pct}%`
    : `Waiting for a connection to finish ${upload.name}… ${pct}%`;
}

/**
 * Send a file device to device. The server gets only the encrypted header, so the clip
 * shows up everywhere; the file itself stays here until another device fetches it.
 */
async function sendDirect(blob, name, mime, { once = false } = {}) {
  try {
    const thumb = await makeThumb(blob);
    const clip = await client.offerFile({ name, mime, size: blob.size, thumb }, { once });
    const f = { id: clip.id, blob, name, mime, chunks: clip.header.chunks, thumb, at: Date.now() };
    held.set(clip.id, f);
    if (blob.size <= HELD_PERSIST_MAX) heldFiles.put(f); // survives a reload; huge files don't
    addLocal({ ...clip, source: blob });
    return true;
  } catch (e) {
    toast(`Couldn't send ${name}: ${e.message}`);
    return false;
  }
}

/** Another device couldn't get a direct file from us. If server storage is allowed, upload it. */
async function relayHeld(id) {
  const f = held.get(id);
  if (!f || !cfg?.relay || relaying.has(id) || f.blob.size > MAX_FILE_BYTES) return;
  relaying.add(id);
  try {
    await client.relay(id, f.chunks);
    const run = () => sendBlob(f.blob, f.name, f.mime, { resume: { id, thumb: f.thumb } });
    uploads = uploads.then(run, run);
    if (await uploads) dropHeld(id);
  } catch { /* the clip is gone; nothing to do */ } finally {
    relaying.delete(id);
  }
}

/** After a sync: answer requests for files we hold, and forget held files whose clip is gone. */
function serveRequests() {
  for (const id of held.keys()) {
    const c = clips.get(id);
    if (!c) dropHeld(id);
    else if (c.stored) dropHeld(id); // it's on the server now
    else if (c.wanted) relayHeld(id);
  }
}

/** Fetch new small direct files right away while their sender is still online, so they're ready. */
// Fetching small direct files ahead of time is a convenience, so it gets a budget: one
// at a time and 50 MB per session. Anything past that waits for you to press Download.
let prefetchBudget = 50 * 1024 * 1024;
let prefetching = Promise.resolve();

function prefetchDirect(ids) {
  if (!direct?.online) return;
  for (const id of ids) {
    const c = clips.get(id);
    if (c && !c.error && c.header.kind === 'file' && c.header.direct && !c.stored && !c.source && !c.header.once &&
        c.header.size <= MAX_FILE_BYTES && c.header.size <= prefetchBudget && !held.has(id)) {
      prefetchBudget -= c.header.size;
      prefetching = prefetching.then(() => (clips.has(id) ? getBlob(c, { wait: false }) : null)).catch(() => {});
    }
  }
}

/**
 * The TURN relay, if this server has one: used only when two devices can't reach each
 * other directly. It forwards the encrypted data without storing it. Each device can
 * turn it off in Settings (it costs the server's owner a little per GB).
 */
async function iceServers() {
  if (cfg?.noTurn) return [];
  if (!ice || Date.now() - ice.at > 6 * 3600 * 1000) ice = { at: Date.now(), servers: await client.iceServers() };
  return ice.servers;
}

const hasTurn = (servers) => servers.some((s) => [].concat(s.urls).some((u) => /^turns?:/.test(u)));

/** Uploads cut off by a reload or a closed tab pick up where they stopped. */
async function resumeUploads() {
  for (const u of await pendingUploads.all()) {
    const c = clips.get(u.id);
    if (!c?.uploading || !(u.blob instanceof Blob)) {
      pendingUploads.remove(u.id);
      continue;
    }
    c.source = u.blob;
    const run = () => sendBlob(u.blob, u.name, u.mime, { once: u.once, resume: u });
    uploads = uploads.then(run, run);
  }
}

/** A small JPEG preview stored inside the (encrypted) clip, so lists render without downloading files. */
async function makeThumb(blob) {
  if (!/^image\/(png|jpeg|webp|gif|bmp|avif)$/.test(blob.type) || typeof createImageBitmap !== 'function') return undefined;
  try {
    const bmp = await createImageBitmap(blob);
    const scale = Math.min(1, 360 / Math.max(bmp.width, bmp.height));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(bmp.width * scale));
    canvas.height = Math.max(1, Math.round(bmp.height * scale));
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
    bmp.close?.();
    const url = canvas.toDataURL('image/jpeg', 0.72);
    return url.length < 80_000 ? url : undefined;
  } catch {
    return undefined;
  }
}

async function sendClipboard() {
  if (bridge) {
    const text = await readAndroidClipboard();
    if (!text) return toast('Clipboard is empty');
    if (await sendText(text)) toast('Clipboard sent');
    return;
  }
  try {
    if (navigator.clipboard?.read) {
      for (const item of await navigator.clipboard.read()) {
        const img = item.types.find((t) => t.startsWith('image/'));
        if (img) {
          const blob = await item.getType(img);
          await sendFiles([new File([blob], `clipboard.${img.split('/')[1]}`, { type: img })]);
          return;
        }
        if (item.types.includes('text/plain')) {
          const text = await (await item.getType('text/plain')).text();
          if (await sendText(text)) toast('Clipboard sent');
          else toast('Clipboard is empty');
          return;
        }
      }
      return toast('Clipboard is empty');
    }
    const text = await navigator.clipboard.readText();
    if (await sendText(text)) toast('Clipboard sent');
    else toast('Clipboard is empty');
  } catch {
    toast("Couldn't read the clipboard. Paste into the box instead.");
  }
}

/** Android only lets the app read the clipboard once its window has focus. */
async function readAndroidClipboard() {
  for (let i = 0; i < 8; i++) {
    const text = bridge.readClipboard();
    if (text) return text;
    await new Promise((r) => setTimeout(r, 250));
  }
  return '';
}

function setBusy(busy) {
  $('send').disabled = busy;
  $('send-clipboard').disabled = busy;
}

// Clip actions

/**
 * A file's contents as a Blob: from memory, from the file this device sent, straight
 * from the device that sent it (direct), or from the server. Server downloads can start
 * while the file is still uploading, can be stopped, and keep their encrypted chunks so
 * pressing the button again continues where it left off.
 */
async function getBlob(c, { wait = true } = {}) {
  if (c.blob) return c.blob;
  if (c.source) return c.source;
  const running = downloads.get(c.id);
  if (running) return running.promise;
  const dl = { controller: new AbortController(), p: 0, state: 'server' };
  downloads.set(c.id, dl);
  const paint = () => paintProgress(c);
  dl.promise = (async () => {
    const blob = c.header.direct ? await fetchDirect(c, dl, paint, wait) : await fromServer(c, dl, paint);
    const cur = clips.get(c.id) || c;
    cur.blob = blob;
    forgetChunks(c.id);
    return blob;
  })().finally(() => {
    downloads.delete(c.id);
    render();
  });
  render();
  return dl.promise;
}

async function fromServer(c, dl, paint) {
  dl.state = 'server';
  const bytes = await client.download(c, {
    signal: dl.controller.signal,
    store: chunkStore(c.id),
    onProgress: (p) => { dl.p = p; paint(); },
  });
  return new Blob([bytes], { type: c.header.mime });
}

/**
 * A direct file: get it from the device that sent it while that device is online.
 * If they can't connect, or it's offline, ask it to upload the file (it only does if
 * its owner allowed server storage) and keep trying either way until stopped.
 */
async function fetchDirect(c, dl, paint, wait) {
  const signal = dl.controller.signal;
  let asked = false;
  let canConnect = true;
  for (;;) {
    const cur = clips.get(c.id);
    if (!cur) throw new Error('This clip was deleted.');
    if (cur.stored) return fromServer(cur, dl, paint);
    if (direct?.online && canConnect) {
      const parts = [];
      dl.state = 'find';
      dl.p = 0;
      paint();
      try {
        await direct.fetch(cur, {
          signal,
          onConnecting: () => { dl.state = 'direct'; paint(); },
          onProgress: (p) => { dl.p = p; paint(); },
          onChunk: (i, bytes) => { parts[i] = new Blob([bytes]); },
        });
        return new Blob(parts, { type: cur.header.mime });
      } catch (e) {
        if (!(e instanceof DirectError)) throw e;
        if (e.kind === 'connect') {
          canConnect = false; // these two networks won't connect directly; only the server can help
          if (e.peer) direct.signal(e.peer, { t: 'relay', clip: c.id });
        }
      }
    }
    if (!wait) throw new DirectError('no_holder', 'Not available right now.');
    if (!asked) {
      asked = true;
      client.want(c.id).catch(() => {});
    }
    dl.state = canConnect ? 'waiting' : 'blocked';
    paint();
    await new Promise((resolve, reject) => {
      const t = setTimeout(resolve, 5000);
      signal.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Cancelled', 'AbortError')); }, { once: true });
    });
    await sync();
  }
}

/** Update one clip's progress text in place (no full re-render while bytes stream). */
function paintProgress(c) {
  const el = document.querySelector(`.clip[data-id="${c.id}"] .progress`);
  if (el) el.textContent = progressText(c);
}

function progressText(c) {
  const dl = downloads.get(c.id);
  const from = c.header?.from || 'the other device';
  if (dl) {
    if (dl.state === 'find') return `Looking for ${from}…`;
    if (dl.state === 'direct') return `Receiving from ${from} · ${Math.round(dl.p * 100)}%`;
    if (dl.state === 'waiting') return `Waiting for ${from} to open Twinpaste…`;
    if (dl.state === 'blocked') return `Can't reach ${from} from this network. Waiting for it to upload…`;
    return `Downloading · ${Math.round(dl.p * 100)}%`;
  }
  if (c.uploading) {
    const p = c.progress ?? (c.header.chunks ? Math.min(1, (c.have || 0) / c.header.chunks) : 0);
    return `Uploading · ${Math.round(p * 100)}%`;
  }
  return '';
}

async function copyText(text, button) {
  let ok = false;
  if (bridge) {
    ok = bridge.copy(text) === true;
  } else {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = legacyCopy(text);
    }
  }
  if (button) flash(button, ok ? 'Copied' : 'Failed');
  else toast(ok ? 'Copied' : 'Copy failed');
  return ok;
}

function legacyCopy(text) {
  const t = document.createElement('textarea');
  t.value = text;
  t.setAttribute('readonly', '');
  t.style.cssText = 'position:fixed;opacity:0;top:0';
  document.body.append(t);
  t.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { /* unsupported */ }
  t.remove();
  return ok;
}

async function copyClip(c, button) {
  if (await copyText(c.header.text, button)) await burnIfOnce(c);
}

const isImage = (c) => /^image\/(png|jpe?g|gif|webp|avif|bmp)$/.test(c.header.mime || '');
const canCopyImage = (c) => !bridge && 'ClipboardItem' in window && isImage(c);

async function copyImage(c, button) {
  try {
    // Safari needs the ClipboardItem created during the click, so hand it a promise.
    const png = getBlob(c).then((b) => toPng(new Blob([b], { type: c.header.mime })));
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
    flash(button, 'Copied');
    await burnIfOnce(c);
  } catch {
    flash(button, 'Failed');
  }
}

async function toPng(blob) {
  if (blob.type === 'image/png') return blob;
  const bmp = await createImageBitmap(blob);
  const canvas = document.createElement('canvas');
  canvas.width = bmp.width;
  canvas.height = bmp.height;
  canvas.getContext('2d').drawImage(bmp, 0, 0);
  return new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
}

async function saveFile(c) {
  let blob;
  try {
    blob = await getBlob(c);
  } catch (e) {
    if (e.name === 'AbortError') return toast('Download stopped. Press it again to continue where it left off.');
    return toast(`Download failed: ${e.message}`);
  }
  if (bridge) {
    toast(await saveOnAndroid(c.header.name, c.header.mime, blob) ? 'Saved to Downloads/Twinpaste' : 'Save failed');
  } else {
    if (!c.url) c.url = URL.createObjectURL(blob);
    const a = h('a', { href: c.url, download: c.header.name });
    document.body.append(a);
    a.click();
    a.remove();
  }
  await burnIfOnce(c);
}

/** Android: small files in one go, big ones a megabyte at a time so nothing has to hold them whole. */
async function saveOnAndroid(name, mime, blob) {
  if (blob.size <= MAX_FILE_BYTES || !bridge.startSave) {
    return bridge.saveFile(name, mime, toB64(new Uint8Array(await blob.arrayBuffer()))) === true;
  }
  const id = bridge.startSave(name, mime);
  if (!id) return false;
  for (let off = 0; off < blob.size; off += CHUNK_BYTES) {
    const part = new Uint8Array(await blob.slice(off, off + CHUNK_BYTES).arrayBuffer());
    if (!bridge.appendSave(id, toB64(part))) {
      bridge.finishSave(id, false);
      return false;
    }
  }
  return bridge.finishSave(id, true) === true;
}

async function burnIfOnce(c) {
  if (!c.header.once) return;
  await deleteClip(c.id, { quiet: true });
  toast('One-time clip used and destroyed');
}

async function deleteClip(id, { quiet = false } = {}) {
  // Deleting a file this device is still sending is the same as cancelling it.
  if (upload && upload.id === id) return upload.controller.abort();
  downloads.get(id)?.controller.abort();
  if (clips.get(id)?.local) {
    forgetLocal(id);
    return render();
  }
  try {
    await client.remove(id);
    dropClip(id);
    render();
  } catch (e) {
    if (!quiet) toast('Delete failed: ' + e.message);
  }
}

async function togglePin(c) {
  if (c.local) {
    c.pinned = !c.pinned;
    c.pinAt = Date.now();
    if (!c.pinned) c.expires = Date.now() + LOCAL_TTL_MS;
    await keepLocal(c);
    direct?.share('*', [toWire(c)]);
    return render();
  }
  try {
    Object.assign(c, await client.pin(c.id, !c.pinned));
    render();
  } catch (e) {
    toast(e.message);
  }
}

// Render

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter((x) => x != null && x !== false));
  return el;
}

const btn = (label, cls, onclick, title) => h('button', { type: 'button', class: cls, onclick, title }, label);

function matches(c, q) {
  if (!q) return true;
  if (c.error) return false;
  const hay = [c.header.text, c.header.name, c.header.from].filter(Boolean).join('\n').toLowerCase();
  return hay.includes(q);
}

function render(freshIds = []) {
  const all = [...clips.values()].sort((a, b) => (b.pinned - a.pinned) || (b.created - a.created));
  const q = query.trim().toLowerCase();
  const shown = all.filter((c) => matches(c, q));
  // The newest clip is the one you almost always want: it alone gets the accent.
  const newest = all.reduce((n, c) => (!n || c.created > n.created ? c : n), null);
  // One clip that can't be drawn (whatever another device sent) must never take the list down.
  $('clips').replaceChildren(...shown.flatMap((c) => {
    try {
      return [clipEl(c, freshIds.includes(c.id), c === newest)];
    } catch (e) {
      console.warn('skipped a clip that could not be shown', e);
      return [];
    }
  }));
  $('search').hidden = all.length < 4 && !query;
  $('no-match').hidden = !q || shown.length > 0;

  const empty = loaded && all.length === 0;
  $('empty').hidden = !empty;
  if (empty) {
    renderQr($('empty-qr'), pairingLink(publicBase(), cfg.key));
    showPairWarning($('empty-warn'));
  }

  // Only offer "Show more" when a text body is clipped.
  requestAnimationFrame(() => {
    for (const art of $('clips').children) {
      const body = art.querySelector('pre.clip-body');
      const more = art.querySelector('.more');
      if (!body || !more) continue;
      const open = art.classList.contains('expanded');
      more.hidden = !open && body.scrollHeight <= body.clientHeight + 4;
      more.textContent = open ? 'Show less' : 'Show more';
    }
  });
}

function clipEl(c, fresh, newest) {
  const lead = newest ? 'primary' : 'ghost';
  const cls = ['clip'];
  if (fresh) cls.push('fresh');
  if (c.error) cls.push('clip-error');
  if (c.pinned) cls.push('pinned');
  const once = !c.error && c.header.once;

  const meta = h('div', { class: 'clip-meta' },
    deviceBadge(c.error ? '?' : c.header.from),
    h('span', { class: 'from' }, c.error ? 'Unreadable' : c.header.from || 'Unknown device'),
    h('time', { datetime: new Date(c.created).toISOString(), title: new Date(c.created).toLocaleString() }, ago(c.created)),
    c.pinned ? h('span', { class: 'tag pin-tag' }, 'Pinned') : null,
    once ? h('span', { class: 'tag warn-tag' }, 'One-time') : null,
    !c.error && c.header.direct && !c.stored
      ? h('span', { class: 'tag direct-tag', title: 'Sent device to device. The server never stored this file.' }, 'Direct')
      : null,
  );
  const actions = h('div', { class: 'clip-actions' });
  let body;

  if (c.error) {
    body = h('p', { class: 'clip-note' }, "This clip can't be decrypted with your vault key.");
  } else if (c.header.kind === 'text') {
    if (once && !c.revealed) {
      body = h('p', { class: 'clip-note' }, `Hidden · ${c.header.text.length} characters. Destroyed after the first copy.`);
      actions.append(
        btn('Copy and destroy', `${lead} small copy`, (e) => copyClip(c, e.currentTarget)),
        btn('Reveal', 'ghost small', () => { c.revealed = true; render(); }),
      );
    } else {
      body = h('pre', { class: 'clip-body' }, c.header.text);
      actions.append(btn(once ? 'Copy and destroy' : 'Copy', `${lead} small copy`, (e) => copyClip(c, e.currentTarget)));
      const url = singleUrl(c.header.text);
      if (url) actions.append(h('a', { class: 'ghost small button', href: url, target: '_blank', rel: 'noopener noreferrer' }, 'Open'));
      actions.append(h('button', {
        type: 'button', class: 'more', hidden: true,
        onclick: (e) => {
          const art = e.currentTarget.closest('.clip');
          art.classList.toggle('expanded');
          e.currentTarget.textContent = art.classList.contains('expanded') ? 'Show less' : 'Show more';
        },
      }, 'Show more'));
    }
  } else {
    body = h('div', {},
      c.header.thumb ? h('img', { class: 'clip-img', src: c.header.thumb, alt: c.header.name }) : null,
      h('div', { class: 'clip-file' },
        h('span', { class: 'name' }, c.header.name),
        h('span', { class: 'size' }, fmtSize(c.header.size)),
        h('span', { class: 'progress', 'aria-live': 'polite' }, progressText(c)),
      ),
    );
    const dl = downloads.get(c.id);
    const sending = upload && upload.id === c.id;
    if (dl) {
      actions.append(btn('Stop', 'ghost small', () => dl.controller.abort(), 'Stop downloading. Pressing Download again continues from here.'));
    } else if (sending) {
      actions.append(btn('Cancel upload', 'ghost small danger', () => upload?.controller.abort(), 'Stop sending this file and remove it from every device'));
    } else {
      if (canCopyImage(c) && !c.uploading) actions.append(btn('Copy', `${lead} small copy`, (e) => copyImage(c, e.currentTarget)));
      actions.append(btn(bridge ? 'Save' : 'Download', canCopyImage(c) && !c.uploading ? 'ghost small' : `${lead} small`, () => saveFile(c)));
    }
  }

  if (!c.error && !once) {
    actions.append(btn(c.pinned ? 'Unpin' : 'Pin', 'small subtle', () => togglePin(c), c.pinned ? 'Let this clip expire normally' : 'Keep this clip until you delete it'));
  }
  actions.append(btn('Delete', 'small del', () => deleteClip(c.id)));
  return h('article', { class: cls.join(' '), 'data-id': c.id }, meta, body, actions);
}

// A round badge with the device's first letter, tinted the same way every time for the same name.
function deviceBadge(name) {
  const n = (name || '?').trim() || '?';
  let hash = 0;
  for (const ch of n) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  return h('span', { class: `badge tone-${hash % 3}`, 'aria-hidden': 'true' }, [...n][0].toUpperCase());
}

function singleUrl(text) {
  const t = text.trim();
  if (!/^https?:\/\/\S+$/i.test(t)) return null;
  try { return new URL(t).href; } catch { return null; }
}

function ago(ts) {
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const hr = Math.round(m / 60);
  if (hr < 24) return `${hr}h ago`;
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function fmtSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function flash(button, label) {
  const old = button.textContent;
  button.textContent = label;
  button.disabled = true;
  setTimeout(() => {
    button.textContent = old;
    button.disabled = false;
  }, 1200);
}

let toastTimer = 0;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
}

// QR codes

function renderQr(el, text) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `-2 -2 ${n + 4} ${n + 4}`);
  svg.setAttribute('shape-rendering', 'crispEdges');
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#000');
  svg.append(path);
  el.replaceChildren(svg);
}

/** A phone can only use a pairing link that points at a public https address. */
function pairWarning(base) {
  let u;
  try { u = new URL(base); } catch { return null; }
  const local = /^(localhost|127\.|\[::1\]|0\.0\.0\.0)/.test(u.host);
  if (!local && u.protocol === 'https:') return null;
  const why = local
    ? `This page is running on ${u.host}, which only exists on this computer, so a phone can't open the link.`
    : `This page uses plain http (${u.host}). Phones only allow the encryption on https pages.`;
  return [
    why + ' Deploy to Cloudflare for an https://…workers.dev address, or for a quick test run ',
    h('code', {}, `cloudflared tunnel --url http://localhost:${u.port || 8787}`),
    ' and open the https link it prints.',
  ];
}

function showPairWarning(el) {
  const w = pairWarning(publicBase());
  el.hidden = !w;
  if (w) el.replaceChildren(...w);
}

function openPair() {
  renderQr($('pair-qr'), pairingLink(publicBase(), cfg.key));
  showPairWarning($('pair-warn'));
  $('pair').showModal();
}

/**
 * A connected device answers a new device's "link me" code by sending it the vault key,
 * encrypted to it. The person confirms the short code first, so a link or QR code from
 * someone else can't trick them into handing over the key.
 */
async function answerLinkRequest(code) {
  let fp;
  try {
    fp = await linkFingerprint(code);
  } catch {
    return toast("That isn't a Twinpaste code.");
  }
  if (!confirm(`Add a new device to your vault?\n\nOnly continue if the new device's screen shows the code ${fp}.`)) return;
  try {
    await client.answerLink(code, { key: cfg.key });
    toast('Device linked. It will open the vault in a moment.');
  } catch (e) {
    toast(`Linking failed: ${e.message}`);
  }
}

// Camera scanner
// Native BarcodeDetector where available (Chrome, Android), jsQR elsewhere (iOS Safari).

let scanStream = null;
let scanRaf = 0;

async function openScanner(onCode) {
  if (!navigator.mediaDevices?.getUserMedia) {
    toast('No camera access here. Type the key instead.');
    return;
  }
  const dlg = $('scanner');
  const video = $('scan-video');
  const status = $('scan-status');
  status.textContent = 'Starting camera…';
  dlg.showModal();
  try {
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
  } catch {
    closeScanner();
    toast('Camera permission was denied.');
    return;
  }
  if (!dlg.open) return closeScanner(); // cancelled while the permission prompt was up
  video.srcObject = scanStream;
  await video.play().catch(() => {});
  status.textContent = 'Point the camera at the code';

  const detect = await makeDetector();
  let busy = false;
  const tick = async () => {
    if (!scanStream) return;
    if (!busy && video.readyState >= 2 && video.videoWidth) {
      busy = true;
      const text = await detect(video).catch(() => null);
      busy = false;
      if (text) {
        if (onCode(text)) {
          closeScanner();
          return;
        }
        status.textContent = "That isn't a Twinpaste code";
      }
    }
    scanRaf = requestAnimationFrame(tick);
  };
  tick();
}

async function makeDetector() {
  if ('BarcodeDetector' in window) {
    try {
      if ((await BarcodeDetector.getSupportedFormats()).includes('qr_code')) {
        const bd = new BarcodeDetector({ formats: ['qr_code'] });
        return async (v) => (await bd.detect(v))[0]?.rawValue || null;
      }
    } catch { /* fall back to jsQR */ }
  }
  await loadScript('vendor/jsQR.js');
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  return async (v) => {
    const w = 480;
    const ht = Math.round((v.videoHeight * w) / v.videoWidth);
    canvas.width = w;
    canvas.height = ht;
    ctx.drawImage(v, 0, 0, w, ht);
    const r = window.jsQR(ctx.getImageData(0, 0, w, ht).data, w, ht, { inversionAttempts: 'dontInvert' });
    return r ? r.data : null;
  };
}

const scripts = {};
function loadScript(src) {
  scripts[src] ||= new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.onload = resolve;
    s.onerror = () => {
      delete scripts[src];
      reject(new Error(`failed to load ${src}`));
    };
    document.head.append(s);
  });
  return scripts[src];
}

function closeScanner() {
  cancelAnimationFrame(scanRaf);
  if (scanStream) for (const t of scanStream.getTracks()) t.stop();
  scanStream = null;
  $('scan-video').srcObject = null;
  if ($('scanner').open) $('scanner').close();
}

// Setup

function guessDevice() {
  if (bridge?.deviceName) return bridge.deviceName();
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'iPad';
  if (/Android/.test(ua)) return 'Android';
  if (/Mac/.test(ua)) return 'Mac';
  if (/Windows/.test(ua)) return 'Windows PC';
  if (/CrOS/.test(ua)) return 'Chromebook';
  if (/Linux/.test(ua)) return 'Linux';
  return 'Browser';
}

function setupServer() {
  if (fixedServer) return fixedServer;
  if (!bridge) return '';
  return $('server-url').value.trim().replace(/\/+$/, '');
}

function selectTab(which, { focus = true } = {}) {
  const isNew = which === 'new';
  $('tab-new').setAttribute('aria-selected', String(isNew));
  $('tab-join').setAttribute('aria-selected', String(!isNew));
  $('pane-new').hidden = !isNew;
  $('pane-join').hidden = isNew;
  if (isNew) cancelOffer();
  if (!isNew && focus && matchMedia('(hover: hover)').matches) $('join-key').focus();
}

/** Ask the server whether it already has a vault: if so, only offer "Join". */
async function checkServer() {
  const base = setupServer();
  if (bridge && !/^https:\/\/[^\s/]+/.test(base)) return;
  try {
    const info = await serverInfo(base);
    const canCreate = info.canCreate;
    $('tabs').hidden = !canCreate;
    $('claimed-note').hidden = canCreate;
    if (!canCreate) selectTab('join', { focus: false });
  } catch {
    $('tabs').hidden = false;
    $('claimed-note').hidden = true;
  }
}

function showSetup(message = '') {
  // Setup may need a different server than the one this page is locked to: start fresh.
  if (document.querySelector('meta[data-lock]')) {
    sessionStorage.setItem('twinpaste-setup-message', message);
    return location.reload();
  }
  message ||= sessionStorage.getItem('twinpaste-setup-message') || '';
  sessionStorage.removeItem('twinpaste-setup-message');
  disconnect();
  client = null;
  $('app').hidden = true;
  $('setup').hidden = false;
  $('server-field').hidden = !bridge;
  if (bridge) $('server-url').value = cfg?.server || '';
  newKey = generateVaultKey();
  $('new-key').textContent = newKey;
  $('join-key').value = '';
  $('device-name').value = guessDevice();
  $('setup-error').textContent = message;
  selectTab('new', { focus: false });
  if (!window.isSecureContext || !crypto.subtle) {
    $('setup-error').textContent =
      `Encryption is blocked because this page isn't served over https (${location.host}). ` +
      'Open your https://…workers.dev address or a cloudflared tunnel link instead.';
    $('setup-go').disabled = true;
    return;
  }
  checkServer();
}

async function finishSetup(keyOverride) {
  const err = $('setup-error');
  err.textContent = '';
  const joining = keyOverride !== undefined || $('tab-join').getAttribute('aria-selected') === 'true';
  let key = keyOverride || newKey;
  if (joining && !keyOverride) {
    const p = parsePairing($('join-key').value);
    if (!p) {
      err.textContent = 'Enter the vault key, or paste a pairing link.';
      return;
    }
    key = p.key;
    if (bridge && p.server && !confirmServer(p.server)) return;
  }
  const server = setupServer();
  if (bridge && !/^https:\/\/[^\s/]+/.test(server)) {
    err.textContent = 'Enter your server URL, starting with https://';
    return;
  }
  const device = $('device-name').value.trim() || guessDevice();

  const go = $('setup-go');
  go.disabled = true;
  go.textContent = 'Unlocking…';
  try {
    const derived = await deriveVault(key);
    const candidate = new VaultClient({ base: server, ...derived, device });
    if (joining) {
      if (!(await candidate.exists())) throw new Error('No vault with this key exists on this server. Check the key.');
    } else {
      await candidate.createVault();
    }
    cfg = { key: formatVaultKey(key), ...derived, device, ...(bridge ? { server } : {}) };
    saveCfg();
    cancelOffer();
    await start();
  } catch (e) {
    err.textContent = e.code === 'server_full'
      ? 'This server already has a vault. Use "Join a vault" with its key or QR code.'
      : e.message;
    if (e.code === 'server_full') checkServer();
  } finally {
    go.disabled = false;
    go.textContent = 'Open vault';
  }
}

/**
 * A pairing code also names its server, and joining sends every future clip there.
 * Never switch servers behind the user's back: name the host and ask, even when no
 * server is set yet, and then let them press "Open vault" themselves.
 */
function confirmServer(server) {
  const current = setupServer();
  if (current === server) return true;
  const host = new URL(server).host;
  const ok = confirm(current
    ? `This code is for the server ${host}, not ${new URL(current).host}.\n\nOnly continue if ${host} is your own server.`
    : `This code is for the server ${host}.\n\nOnly continue if ${host} is your own server.`);
  if (ok) $('server-url').value = server;
  return ok ? 'changed' : false;
}

function applyPairing(p, { submit = false } = {}) {
  if (bridge && p.server) {
    const ok = confirmServer(p.server);
    if (!ok) return;
    if (ok === 'changed') submit = false;
  }
  selectTab('join', { focus: false });
  $('join-key').value = p.key;
  if (submit) finishSetup();
  else $('setup-go').focus();
}

/** "Show a code": this new device displays a one-time public key and waits for a connected device. */
async function showLinkOffer() {
  const server = setupServer();
  if (bridge && !/^https:\/\/[^\s/]+/.test(server)) {
    $('setup-error').textContent = 'Enter your server URL first.';
    return;
  }
  cancelOffer();
  const mine = await createLinkOffer();
  offer = mine;
  renderQr($('link-qr'), linkRequestUrl(bridge ? server : location.origin, mine.code));
  $('link-code').textContent = await linkFingerprint(mine.code);
  $('link-offer').hidden = false;
  $('link-status').textContent = 'Waiting for a connected device to scan this…';
  const deadline = Date.now() + 5 * 60 * 1000;
  while (offer === mine && Date.now() < deadline) {
    try {
      const payload = await takeLink(server, mine);
      if (payload && offer === mine) {
        $('link-status').textContent = 'Received. Unlocking…';
        await finishSetup(payload.key);
        return;
      }
    } catch { /* keep waiting through network blips */ }
    await new Promise((r) => setTimeout(r, 2000));
  }
  if (offer === mine) {
    $('link-status').textContent = 'This code expired.';
    offer = null;
  }
}

function cancelOffer() {
  offer = null;
  $('link-offer').hidden = true;
}

// App lifecycle

/**
 * The Android app's page policy has to allow any https server until one is chosen.
 * Once it is, add a second policy that only allows that server. Browsers enforce
 * every policy on the page, so this narrows what a script injected later could reach.
 */
function lockConnections() {
  if (!bridge || !cfg?.server || document.querySelector('meta[data-lock]')) return;
  const { host } = new URL(cfg.server);
  const meta = document.createElement('meta');
  meta.httpEquiv = 'Content-Security-Policy';
  meta.content = `connect-src 'self' https://${host} wss://${host}`;
  meta.dataset.lock = '';
  document.head.append(meta);
}

async function start() {
  lockConnections();
  client = new VaultClient({ base: apiBase(), secret: cfg.secret, aes: cfg.aes, device: cfg.device });
  const me = client;
  direct = new Direct({
    key: () => me.key(),
    send: (m) => { if (socket?.readyState === 1) socket.send(JSON.stringify(m)); },
    hasFile: (id) => held.get(id) || null,
    readChunk: async (id, i) => new Uint8Array(await held.get(id).blob.slice(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES).arrayBuffer()),
    onRelay: (id) => relayHeld(id),
    ice: iceServers,
    onReady: () => direct.post('*', { t: 'sync' }), // catch up on clips sent while this device was away
    onMessage: (from, m) => { onDirectMessage(from, m).catch(() => {}); },
  });
  ice = null;
  held.clear();
  for (const f of await heldFiles.all()) if (f.blob instanceof Blob) held.set(f.id, f);
  $('setup').hidden = true;
  $('app').hidden = false;
  clearClips();
  await loadLocal();
  rev = 0;
  loaded = false;
  render();
  setStatus();
  $('status').lastElementChild.textContent = 'Connecting';
  connect();
  await sync();
  if (!client) return;
  resumeUploads();
  serveRequests();
  keepChunksFor(new Set(clips.keys()));
  await handleIncoming();
}

function vaultGone(message) {
  localStorage.removeItem(STORE);
  cfg = null;
  upload?.controller.abort();
  for (const dl of downloads.values()) dl.controller.abort();
  clearTransfers();
  held.clear();
  clearClips();
  for (const d of ['settings', 'pair']) if ($(d).open) $(d).close();
  showSetup(message);
}

/** Things handed to us from outside: Android shares/shortcuts, or the PWA share target. */
async function handleIncoming() {
  if (bridge) {
    await window.onAndroidShare();
    await window.onAndroidAction();
    return;
  }
  // Shared from another app through the installed PWA. Any web page could open this URL,
  // so the text only goes into the box: nothing is sent until the user presses Send.
  const p = new URLSearchParams(location.search);
  if (!p.has('share')) return;
  history.replaceState(null, '', location.pathname);
  const text = [p.get('text'), p.get('url')].filter(Boolean).join('\n') || p.get('title');
  if (!text) return;
  const input = $('input');
  input.value = text;
  input.dispatchEvent(new Event('input'));
  input.focus();
  toast('Shared text is in the box. Press Send to add it.');
}

window.onAndroidShare = async () => {
  if (!client || !bridge) return;
  const raw = bridge.takeShare();
  if (!raw) return;
  let sent = 0;
  for (const s of JSON.parse(raw)) {
    const ok = s.kind === 'text'
      ? await sendText(s.text, { once: false })
      : await sendBytes(s.name, s.mime, fromB64(s.data));
    if (ok) sent++;
  }
  if (sent) toast(sent === 1 ? 'Sent to your vault' : `${sent} items sent to your vault`);
};

window.onAndroidAction = async () => {
  if (!client || !bridge?.takeAction) return;
  const action = bridge.takeAction();
  if (action === 'send-clipboard') await sendClipboard();
  if (action === 'copy-latest') {
    await (syncing || Promise.resolve());
    const latest = [...clips.values()]
      .filter((c) => !c.error && c.header.kind === 'text')
      .sort((a, b) => b.created - a.created)[0];
    if (!latest) return toast('No text clips yet');
    await copyClip(latest);
  }
};

// Settings

async function openSettings() {
  $('set-device').value = cfg.device;
  $('set-relay').checked = !!cfg.relay;
  $('set-turn').checked = !cfg.noTurn;
  $('turn-field').hidden = true;
  client.iceServers().then((servers) => { $('turn-field').hidden = !hasTurn(servers); });
  $('set-server-field').hidden = !bridge;
  $('set-server').value = cfg.server || '';
  $('set-key').textContent = cfg.key;
  $('set-key').classList.add('blurred');
  $('stats').replaceChildren();
  $('limits-note').textContent = '';
  $('settings').showModal();
  try {
    const info = await client.vaultInfo();
    $('stats').replaceChildren(
      h('div', {}, h('dt', {}, 'Clips'), h('dd', {}, `${info.clips} of ${info.limits.maxClips}`)),
      h('div', {}, h('dt', {}, 'Storage'), h('dd', {}, `${fmtSize(info.bytes)} of ${fmtSize(info.limits.maxBytes)}`)),
      h('div', {}, h('dt', {}, 'Online now'), h('dd', {}, String(info.devices))),
    );
    $('limits-note').textContent =
      `Clips are deleted after ${info.limits.ttlDays} days unless pinned. Files up to ${fmtSize(info.limits.maxFile)}.`;
  } catch { /* stats are optional */ }
}

// Wiring

function wire() {
  if (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) $('mod-key').textContent = '⌘';

  $('tab-new').addEventListener('click', () => selectTab('new'));
  $('tab-join').addEventListener('click', () => selectTab('join'));
  $('regen-key').addEventListener('click', () => {
    newKey = generateVaultKey();
    $('new-key').textContent = newKey;
  });
  $('copy-new-key').addEventListener('click', (e) => copyText(newKey, e.currentTarget));
  $('setup-go').addEventListener('click', () => finishSetup());
  $('join-key').addEventListener('keydown', (e) => { if (e.key === 'Enter') finishSetup(); });
  $('server-url').addEventListener('change', checkServer);
  $('scan').addEventListener('click', () => openScanner((text) => {
    const p = parsePairing(text);
    if (!p) return false;
    applyPairing(p, { submit: true });
    return true;
  }));
  $('show-link').addEventListener('click', showLinkOffer);
  $('link-cancel').addEventListener('click', cancelOffer);

  const input = $('input');
  const autosize = () => {
    input.style.height = 'auto';
    input.style.height = `${input.scrollHeight}px`;
  };
  input.addEventListener('input', autosize);
  const submit = async () => {
    const text = input.value;
    // Only clear the box if it still holds what we sent: the user may have typed on meanwhile.
    if ((await sendText(text)) && input.value === text) {
      input.value = '';
      autosize();
    }
  };
  $('send').addEventListener('click', submit);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      submit();
    }
  });
  $('send-clipboard').addEventListener('click', sendClipboard);
  $('attach').addEventListener('change', async (e) => {
    const files = [...e.target.files];
    e.target.value = '';
    await sendFiles(files);
  });
  $('search').addEventListener('input', (e) => {
    query = e.target.value;
    render();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && !$('app').hidden && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) {
      e.preventDefault();
      $('search').hidden = false;
      $('search').focus();
    }
  });

  // Paste files anywhere; paste text outside the box lands in the box.
  document.addEventListener('paste', async (e) => {
    if ($('app').hidden || document.querySelector('dialog[open]')) return;
    const files = [...(e.clipboardData?.files || [])];
    if (files.length) {
      e.preventDefault();
      await sendFiles(files);
      return;
    }
    if (e.target !== input && !(e.target instanceof HTMLInputElement)) {
      const text = e.clipboardData?.getData('text/plain');
      if (text) {
        e.preventDefault();
        input.value = text;
        autosize();
        input.focus();
      }
    }
  });

  // Drag and drop files onto the page.
  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer?.types.includes('Files')) return;
    dragDepth++;
    $('composer').classList.add('dragging');
  });
  window.addEventListener('dragleave', () => {
    if (--dragDepth <= 0) {
      dragDepth = 0;
      $('composer').classList.remove('dragging');
    }
  });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', async (e) => {
    e.preventDefault();
    dragDepth = 0;
    $('composer').classList.remove('dragging');
    if ($('app').hidden || !e.dataTransfer?.files.length) return;
    await sendFiles(e.dataTransfer.files);
  });

  // Pairing
  $('open-pair').addEventListener('click', openPair);
  $('copy-pair-link').addEventListener('click', (e) => copyText(pairingLink(publicBase(), cfg.key), e.currentTarget));
  $('scan-new-device').addEventListener('click', () => {
    $('pair').close();
    openScanner((text) => {
      const req = parseLinkRequest(text);
      if (!req) return false;
      answerLinkRequest(req.code);
      return true;
    });
  });
  $('scan-cancel').addEventListener('click', closeScanner);
  $('scanner').addEventListener('close', closeScanner); // Esc

  // Settings
  $('open-settings').addEventListener('click', openSettings);
  $('set-turn').addEventListener('change', (e) => {
    cfg.noTurn = !e.target.checked;
    saveCfg();
  });
  $('set-relay').addEventListener('change', (e) => {
    cfg.relay = e.target.checked;
    saveCfg();
    if (cfg.relay) serveRequests();
  });
  $('set-device').addEventListener('change', (e) => {
    cfg.device = e.target.value.trim() || guessDevice();
    client.device = cfg.device;
    saveCfg();
  });
  $('set-server').addEventListener('change', (e) => {
    const server = e.target.value.trim().replace(/\/+$/, '');
    if (!/^https:\/\/[^\s/]+/.test(server)) {
      e.target.value = cfg.server;
      return toast('The server address must start with https://');
    }
    cfg.server = server;
    saveCfg();
    // The page's connection policy is locked to the old server, so reload to pick up the new one.
    location.reload();
  });
  $('set-key').addEventListener('click', (e) => e.currentTarget.classList.toggle('blurred'));
  $('copy-key').addEventListener('click', (e) => copyText(cfg.key, e.currentTarget));
  $('wipe').addEventListener('click', async () => {
    if (!confirm('Delete every clip in this vault, on all devices?')) return;
    try {
      await client.wipe();
      clearClips();
      render();
      $('settings').close();
      toast('All clips deleted');
    } catch (e) {
      toast(`Failed: ${e.message}`);
    }
  });
  $('upload-cancel').addEventListener('click', () => upload?.controller.abort());
  window.addEventListener('online', showUpload);
  window.addEventListener('offline', showUpload);
  $('logout').addEventListener('click', () => {
    if (!confirm('Disconnect this device? You will need the vault key or a QR code to reconnect.')) return;
    vaultGone('');
  });
  $('destroy').addEventListener('click', async () => {
    if (!confirm('Delete the vault and all its clips for every device? This cannot be undone.')) return;
    try {
      await client.deleteVault();
      vaultGone('Vault deleted.');
    } catch (e) {
      toast(`Failed: ${e.message}`);
    }
  });

  // Stay current when the app comes back to the foreground; go quiet in the background.
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return disconnect();
    if (client) {
      connect();
      sync();
    }
  });
  window.addEventListener('online', () => {
    if (!client) return;
    connect();
    sync();
  });

  // Refresh "3m ago" labels.
  setInterval(() => {
    for (const t of document.querySelectorAll('.clip-meta time')) t.textContent = ago(Date.parse(t.getAttribute('datetime')));
  }, 30_000);
}

// Boot

// Opened from a QR code or link? Take what's in the fragment and scrub it from the address bar.
const incomingKey = /(?:^#|&)k=/.test(location.hash) ? parsePairing(location.href) : null;
const incomingLink = /(?:^#|&)link=/.test(location.hash) ? parseLinkRequest(location.href) : null;
if (incomingKey || incomingLink) history.replaceState(null, '', location.pathname + location.search);

wire();
if (cfg) {
  start()
    .then(async () => {
      if (incomingKey && normalizeVaultKey(incomingKey.key) !== normalizeVaultKey(cfg.key)) {
        toast('This device is already connected to a different vault.');
      }
      if (incomingLink) await answerLinkRequest(incomingLink.code);
    })
    .catch(() => showSetup());
} else {
  showSetup();
  if (incomingKey) applyPairing(incomingKey);
  if (incomingLink) toast('Open this on a device that is already connected to your vault.');
}

if ('serviceWorker' in navigator && !bridge && location.protocol === 'https:') {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
