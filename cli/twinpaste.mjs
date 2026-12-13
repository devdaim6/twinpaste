#!/usr/bin/env node
// Twinpaste from the terminal. Same encryption and protocol as the apps (it reuses web/vault-client.js).
//
//   twinpaste login <pairing-link | vault-key> [--server URL] [--name NAME]
//   twinpaste send [text...]            text from arguments, or piped stdin
//   twinpaste send --file PATH          any file up to 25 MB (always through the server)
//   twinpaste send --once ...           one-time clip
//   twinpaste send --via-server ...     store it on the server instead of sending it device to device
//   twinpaste latest                    print the newest text clip (pipe it anywhere)
//   twinpaste list                      recent clips
//   twinpaste watch [--copy]            print clips as they arrive; --copy puts text on this clipboard
//   twinpaste logout
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync, chmodSync, renameSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { join, basename } from 'node:path';
import { spawnSync } from 'node:child_process';
import { deriveVault, encryptClip, decryptClip } from '../web/crypto.js';
import { VaultClient, parsePairing, ONE_TIME_SECONDS } from '../web/vault-client.js';
import { Direct, toWire, cleanTextClip, cleanGone, LOCAL_TTL_MS, LOCAL_SHARE_MAX, LOCAL_KEEP_MAX } from '../web/direct.js';

const CONFIG_DIR = join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'twinpaste');
const CONFIG = join(CONFIG_DIR, 'config.json');
const HISTORY = join(CONFIG_DIR, 'history.json'); // device-to-device clips, sealed with the vault key

function fail(message) {
  console.error(`twinpaste: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--once' || a === '--copy' || a === '--via-server' || a === '--help' || a === '-h') flags[a.replace(/^-+/, '')] = true;
    else if (a === '--file' || a === '--server' || a === '--name') flags[a.slice(2)] = argv[++i];
    else rest.push(a);
  }
  return { flags, rest };
}

function loadConfig() {
  if (!existsSync(CONFIG)) fail('not logged in. Run: twinpaste login <pairing-link or vault key> --server https://your-server');
  return JSON.parse(readFileSync(CONFIG, 'utf8'));
}

function clientFrom(cfg) {
  return new VaultClient({ base: cfg.server, secret: cfg.secret, aes: cfg.aes, device: cfg.device });
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const parts = [];
  for await (const chunk of process.stdin) parts.push(chunk);
  return Buffer.concat(parts).toString('utf8');
}

/** Put text on this machine's clipboard with whatever tool is installed. */
function copyToClipboard(text) {
  const tools = process.platform === 'darwin'
    ? [['pbcopy', []]]
    : process.platform === 'win32'
      ? [['clip', []]]
      : [['wl-copy', []], ['xclip', ['-selection', 'clipboard']], ['xsel', ['--clipboard', '--input']]];
  for (const [cmd, args] of tools) {
    const r = spawnSync(cmd, args, { input: text });
    if (!r.error && r.status === 0) return true;
  }
  return false;
}

// Anyone with the vault key can write a clip, so strip control characters before printing:
// escape sequences in a clip must not be able to drive the terminal.
// eslint-disable-next-line no-control-regex
const printable = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');

function describe(c) {
  if (c.error) return '[unreadable]';
  if (c.header.kind === 'file') return `[file] ${printable(c.header.name)} (${Math.round(c.header.size / 1024)} KB)`;
  if (c.header.once) return '[one-time text]';
  const line = printable(c.header.text).replace(/\s+/g, ' ').trim();
  return line.length > 100 ? `${line.slice(0, 99)}…` : line;
}

const from = (c) => (c.error ? '?' : printable(c.header.from || 'unknown'));

// Device to device
//
// Like the apps, the CLI sends text straight to the devices online with it, through the
// vault's WebSocket, and keeps its own sealed history in HISTORY. When it connects it
// asks the others what it missed and hands over what they missed.

async function readHistory(key) {
  const clips = new Map();
  const gone = new Map();
  let raw = {};
  try { raw = JSON.parse(readFileSync(HISTORY, 'utf8')) || {}; } catch { /* none yet, or unreadable */ }
  const now = Date.now();
  for (const [id, until] of cleanGone(raw.gone, now)) gone.set(id, until);
  for (const r of Array.isArray(raw.clips) ? raw.clips : []) {
    if (!r || typeof r.id !== 'string' || typeof r.ct !== 'string' || gone.has(r.id)) continue;
    try {
      const sealed = await decryptClip(key, r.id, r.ct);
      // Current files seal the dates and pin state with the text; older ones kept them outside.
      const c = cleanTextClip(sealed.header ? { id: r.id, ...sealed } : { ...r, header: sealed }, now);
      if (c && (c.pinned || c.expires > now)) clips.set(c.id, c);
    } catch { /* sealed with another key */ }
  }
  return { clips, gone };
}

async function writeHistory(key, h) {
  const clips = [];
  for (const c of h.clips.values()) {
    const { header, created, expires, pinned, pinAt } = c;
    clips.push({ id: c.id, ct: await encryptClip(key, c.id, { header, created, expires, pinned: !!pinned, pinAt: pinAt || 0 }) });
  }
  mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  chmodSync(CONFIG_DIR, 0o700);
  // Write a temporary file and swap it in, so a crash never leaves half a history behind.
  const tmp = `${HISTORY}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify({ v: 2, clips, gone: [...h.gone] }), { mode: 0o600 });
  renameSync(tmp, HISTORY);
}

/**
 * Join the vault's device-to-device traffic. `ready` resolves once we know who's online
 * (or after a few seconds if the server can't be reached). With `keep`, it reconnects.
 */
async function openMesh(client, { onNew, onServer, keep = false } = {}) {
  const key = await client.key();
  const hist = await readHistory(key);
  const replies = new Set();
  let ws = null;
  let closed = false;
  let saving = Promise.resolve();
  const save = () => { saving = saving.then(() => writeHistory(key, hist)); return saving; };
  let markReady;
  const ready = new Promise((resolve) => { markReady = resolve; setTimeout(resolve, 5000); });

  const answered = new Map(); // peer -> when we last sent it our history
  const share = (to) => {
    const now = Date.now();
    if (to !== '*') {
      if (now - (answered.get(to) || 0) < 30_000) return null;
      answered.set(to, now);
    }
    const items = [...hist.clips.values()]
      .filter((c) => c.pinned || c.expires > now)
      .sort((a, b) => b.created - a.created)
      .slice(0, LOCAL_SHARE_MAX)
      .map(toWire);
    return direct.share(to, items, [...hist.gone]);
  };

  const direct = new Direct({
    key: () => client.key(),
    send: (m) => { if (ws?.readyState === 1) ws.send(JSON.stringify(m)); },
    hasFile: () => null, // files from the CLI go through the server
    readChunk: async () => { throw new Error('no files here'); },
    onReady: () => {
      direct.post('*', { t: 'sync' });
      share('*');
      markReady();
    },
    onMessage: (peer, m) => {
      if (m.t === 'sync') return share(peer);
      const now = Date.now();
      let changed = false;
      const tombs = m.t === 'gone' ? cleanGone([[m.id, m.until]], now) : m.t === 'clips' ? cleanGone(m.gone, now) : [];
      for (const [id, until] of tombs) changed = forget(id, until) || changed;
      if (m.t === 'clips' && Array.isArray(m.items)) {
        replies.add(peer);
        for (const raw of m.items.slice(0, LOCAL_SHARE_MAX)) {
          const c = cleanTextClip(raw, now);
          if (!c || hist.gone.has(c.id) || (!c.pinned && c.expires <= now)) continue;
          const mine = hist.clips.get(c.id);
          if (mine) {
            // A newer pin change wins, but never shortens a clip's life.
            if (c.pinAt > (mine.pinAt || 0)) {
              Object.assign(mine, { pinned: c.pinned, pinAt: c.pinAt, expires: Math.max(mine.expires, c.expires) });
              changed = true;
            }
            continue;
          }
          hist.clips.set(c.id, c);
          changed = true;
          onNew?.(c);
        }
        trim();
      }
      if (changed) save();
    },
  });

  /** Remember a delete (a tombstone can be extended, never shortened). Returns whether anything changed. */
  function forget(id, until) {
    let changed = hist.clips.delete(id);
    if (!(hist.gone.get(id) >= until)) {
      hist.gone.set(id, until);
      changed = true;
    }
    return changed;
  }

  /** Keep at most LOCAL_KEEP_MAX clips, dropping the oldest unpinned ones first. */
  function trim() {
    const all = [...hist.clips.values()].sort((a, b) => (a.pinned - b.pinned) || (a.created - b.created));
    for (const c of all.slice(0, Math.max(0, all.length - LOCAL_KEEP_MAX))) hist.clips.delete(c.id);
  }

  const connect = (attempt = 0) => {
    ws = client.socket();
    const ping = setInterval(() => ws.readyState === 1 && ws.send('ping'), 25_000);
    ws.onmessage = (e) => {
      if (e.data === 'pong') return;
      let msg;
      try { msg = JSON.parse(e.data); } catch { return; }
      if (!direct.onSocket(msg)) onServer?.(msg);
    };
    ws.onopen = () => { attempt = 0; };
    ws.onclose = (e) => {
      clearInterval(ping);
      direct.reset();
      if (e.code === 4001) fail('the vault was deleted');
      if (keep && !closed) setTimeout(() => connect(attempt + 1), Math.min(30_000, 1000 * 2 ** attempt));
      else markReady();
    };
  };
  connect();

  return {
    direct,
    hist,
    ready,
    add(c) {
      hist.clips.set(c.id, c);
      return save();
    },
    /** Wait for the online devices to answer our "what did I miss" (at most `ms`). */
    async settle(ms = 1500) {
      const t = Date.now();
      while (Date.now() - t < ms && replies.size < direct.peers.size) await new Promise((r) => setTimeout(r, 50));
      await saving;
    },
    /** Let queued messages leave, then disconnect. */
    async close() {
      closed = true;
      const t = Date.now();
      while (ws?.readyState === 1 && ws.bufferedAmount > 0 && Date.now() - t < 5000) await new Promise((r) => setTimeout(r, 50));
      await new Promise((r) => setTimeout(r, 300));
      await saving;
      ws?.close();
    },
  };
}

/** Server clips plus device-to-device ones, newest first. */
async function everything(client, mesh) {
  let server = [];
  try { server = (await client.list()).clips; } catch { /* offline: local history only */ }
  const ids = new Set(server.map((c) => c.id));
  return [...server, ...[...mesh.hist.clips.values()].filter((c) => !ids.has(c.id))].sort((a, b) => b.created - a.created);
}

async function login({ flags, rest }) {
  const input = rest[0];
  if (!input) fail('usage: twinpaste login <pairing-link | vault-key> [--server URL] [--name NAME]');
  const p = parsePairing(input);
  if (!p) fail("that isn't a vault key or pairing link");
  const server = (flags.server || p.server || '').replace(/\/+$/, '');
  const local = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(server);
  if (!/^https:\/\//.test(server) && !local) fail('the server must use https:// (pass --server https://your-server, or log in with a pairing link)');
  const derived = await deriveVault(p.key);
  const device = flags.name || `${hostname()} (terminal)`;
  const client = new VaultClient({ base: server, ...derived, device });
  if (!(await client.exists())) fail('no vault with this key exists on that server');
  mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  chmodSync(CONFIG_DIR, 0o700);
  // Only the derived credentials are stored, not the vault key itself.
  writeFileSync(CONFIG, JSON.stringify({ server, ...derived, device }, null, 2), { mode: 0o600 });
  chmodSync(CONFIG, 0o600);
  console.log(`Logged in to ${server} as "${device}".`);
}

async function send({ flags, rest }) {
  const client = clientFrom(loadConfig());
  if (flags.file) {
    const bytes = readFileSync(flags.file);
    const c = await client.sendFile({ name: basename(flags.file), mime: guessMime(flags.file), bytes }, {
      once: !!flags.once,
      onProgress: (p) => process.stderr.write(`\rUploading… ${Math.round(p * 100)}%`),
    });
    process.stderr.write('\n');
    console.log(`Sent ${c.header.name}`);
    return;
  }
  const text = rest.length ? rest.join(' ') : await readStdin();
  if (!text.trim()) fail('nothing to send (pass text, pipe something in, or use --file)');
  if (flags['via-server']) {
    await client.sendText(text, { once: !!flags.once });
    console.log('Sent (stored on the server)');
    return;
  }
  const cfg = loadConfig();
  const now = Date.now();
  const clip = {
    id: crypto.randomUUID(),
    created: now,
    expires: now + (flags.once ? ONE_TIME_SECONDS * 1000 : LOCAL_TTL_MS),
    pinned: false,
    pinAt: 0,
    header: { v: 1, kind: 'text', text, direct: true, ...(flags.once ? { once: true } : {}), from: cfg.device, at: now },
  };
  const mesh = await openMesh(client);
  await mesh.add(clip); // shared with every online device as soon as we've connected
  await mesh.ready;
  const n = mesh.direct.peers.size;
  await mesh.close();
  if (n) console.log(`Sent to ${n} device${n === 1 ? '' : 's'}`);
  else console.log('No other device is online. Saved here: it goes out the next time twinpaste runs while another device is online (or use --via-server).');
}

async function latest() {
  const client = clientFrom(loadConfig());
  const mesh = await openMesh(client);
  await mesh.ready;
  await mesh.settle();
  const clips = await everything(client, mesh);
  await mesh.close();
  const c = clips.filter((x) => !x.error && x.header.kind === 'text').sort((a, b) => b.created - a.created)[0];
  if (!c) fail('no text clips yet');
  // On a terminal, escape sequences in a clip could drive the terminal itself, so print
  // only plain text (keeping line breaks). Piped output stays byte-for-byte.
  if (process.stdout.isTTY) process.stdout.write(c.header.text.split(/\r?\n/).map(printable).join('\n') + '\n');
  else process.stdout.write(c.header.text);
}

async function list() {
  const client = clientFrom(loadConfig());
  const mesh = await openMesh(client);
  await mesh.ready;
  await mesh.settle();
  const clips = await everything(client, mesh);
  await mesh.close();
  for (const c of clips.slice(0, 20)) {
    const when = new Date(c.created).toLocaleString();
    console.log(`${c.pinned ? '[pinned] ' : ''}${c.header?.direct ? '[direct] ' : ''}${when}  ${from(c)}: ${describe(c)}`);
  }
  if (!clips.length) console.log('No clips yet.');
}

async function watch({ flags }) {
  const cfg = loadConfig();
  const client = clientFrom(cfg);
  let rev = 0;
  try { ({ rev } = await client.list()); } catch { /* the socket retries */ }
  console.error(`Watching ${cfg.server}${flags.copy ? ' (copying new text clips to this clipboard)' : ''}. Ctrl+C to stop.`);
  const show = (c) => {
    if (!c.error && c.header.from === cfg.device) return;
    console.log(`${new Date(c.created).toLocaleTimeString()}  ${from(c)}: ${describe(c)}`);
    if (flags.copy && !c.error && c.header.kind === 'text' && !c.header.once) {
      if (!copyToClipboard(c.header.text)) console.error('  (no clipboard tool found: install wl-clipboard or xclip)');
    }
  };
  let busy = Promise.resolve();
  const pull = () => {
    busy = busy.then(async () => {
      const data = await client.list(rev);
      rev = data.rev;
      for (const c of data.clips.sort((a, b) => a.created - b.created)) show(c);
    }).catch((e) => console.error(`sync failed: ${e.message}`));
  };
  // Server clips arrive as a new rev; device-to-device clips arrive as they're sent.
  await openMesh(client, {
    keep: true,
    onNew: show,
    onServer: (msg) => { if (msg.rev !== undefined && msg.rev !== rev) pull(); },
  });
}

function logout() {
  rmSync(CONFIG, { force: true });
  rmSync(HISTORY, { force: true });
  console.log('Logged out. The vault key was removed from this machine.');
}

function guessMime(path) {
  const ext = path.toLowerCase().split('.').pop();
  return {
    png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
    pdf: 'application/pdf', txt: 'text/plain', md: 'text/markdown', json: 'application/json',
    zip: 'application/zip', mp4: 'video/mp4', mp3: 'audio/mpeg',
  }[ext] || 'application/octet-stream';
}

const HELP = `Twinpaste: your end-to-end encrypted clipboard, from the terminal.

  twinpaste login <pairing-link | vault-key> [--server URL] [--name NAME]
  twinpaste send [text...]          send text (or pipe it: echo hi | twinpaste send)
  twinpaste send --file PATH        send a file (up to 25 MB, through the server)
  twinpaste send --once ...         one-time clip: hidden, destroyed after the first copy
  twinpaste send --via-server ...   store the clip on the server instead of sending it device to device
  twinpaste latest                  print the newest text clip
  twinpaste list                    show recent clips
  twinpaste watch [--copy]          stream new clips; --copy puts them on this clipboard
  twinpaste logout`;

const [command, ...argv] = process.argv.slice(2);
const args = parseArgs(argv);
const commands = { login, send, latest, list, watch, logout };
if (!command || args.flags.help || command === 'help' || !commands[command]) {
  console.log(HELP);
  process.exit(command && !commands[command] && command !== 'help' ? 1 : 0);
}
commands[command](args)
  .then(() => { if (command !== 'watch') process.exit(0); })
  .catch((e) => fail(e.message));
