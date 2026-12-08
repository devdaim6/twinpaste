#!/usr/bin/env node
// Twinpaste from the terminal. Same encryption and protocol as the apps (it reuses web/vault-client.js).
//
//   twinpaste login <pairing-link | vault-key> [--server URL] [--name NAME]
//   twinpaste send [text...]            text from arguments, or piped stdin
//   twinpaste send --file PATH          any file up to 25 MB
//   twinpaste send --once ...           one-time clip
//   twinpaste latest                    print the newest text clip (pipe it anywhere)
//   twinpaste list                      recent clips
//   twinpaste watch [--copy]            print clips as they arrive; --copy puts text on this clipboard
//   twinpaste logout
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync, chmodSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { join, basename } from 'node:path';
import { spawnSync } from 'node:child_process';
import { deriveVault } from '../web/crypto.js';
import { VaultClient, parsePairing } from '../web/vault-client.js';

const CONFIG_DIR = join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'twinpaste');
const CONFIG = join(CONFIG_DIR, 'config.json');

function fail(message) {
  console.error(`twinpaste: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--once' || a === '--copy' || a === '--help' || a === '-h') flags[a.replace(/^-+/, '')] = true;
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
  await client.sendText(text, { once: !!flags.once });
  console.log('Sent');
}

async function latest() {
  const { clips } = await clientFrom(loadConfig()).list();
  const c = clips.filter((x) => !x.error && x.header.kind === 'text').sort((a, b) => b.created - a.created)[0];
  if (!c) fail('no text clips yet');
  // On a terminal, escape sequences in a clip could drive the terminal itself, so print
  // only plain text (keeping line breaks). Piped output stays byte-for-byte.
  if (process.stdout.isTTY) process.stdout.write(c.header.text.split(/\r?\n/).map(printable).join('\n') + '\n');
  else process.stdout.write(c.header.text);
}

async function list() {
  const { clips } = await clientFrom(loadConfig()).list();
  clips.sort((a, b) => b.created - a.created);
  for (const c of clips.slice(0, 20)) {
    const when = new Date(c.created).toLocaleString();
    console.log(`${c.pinned ? '[pinned] ' : ''}${when}  ${from(c)}: ${describe(c)}`);
  }
  if (!clips.length) console.log('No clips yet.');
}

async function watch({ flags }) {
  const cfg = loadConfig();
  const client = clientFrom(cfg);
  let { rev } = await client.list();
  console.error(`Watching ${cfg.server}${flags.copy ? ' (copying new text clips to this clipboard)' : ''}. Ctrl+C to stop.`);
  let busy = Promise.resolve();
  const pull = () => {
    busy = busy.then(async () => {
      const data = await client.list(rev);
      rev = data.rev;
      for (const c of data.clips.sort((a, b) => a.created - b.created)) {
        if (!c.error && c.header.from === cfg.device) continue;
        console.log(`${new Date(c.created).toLocaleTimeString()}  ${from(c)}: ${describe(c)}`);
        if (flags.copy && !c.error && c.header.kind === 'text' && !c.header.once) {
          if (!copyToClipboard(c.header.text)) console.error('  (no clipboard tool found: install wl-clipboard or xclip)');
        }
      }
    }).catch((e) => console.error(`sync failed: ${e.message}`));
  };
  const open = (attempt = 0) => {
    const ws = client.socket();
    const ping = setInterval(() => ws.readyState === 1 && ws.send('ping'), 25_000);
    ws.onopen = () => { attempt = 0; pull(); };
    ws.onmessage = (e) => { if (e.data !== 'pong') pull(); };
    ws.onclose = (e) => {
      clearInterval(ping);
      if (e.code === 4001) fail('the vault was deleted');
      setTimeout(() => open(attempt + 1), Math.min(30_000, 1000 * 2 ** attempt));
    };
  };
  open();
}

function logout() {
  rmSync(CONFIG, { force: true });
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
  twinpaste send --file PATH        send a file (up to 25 MB)
  twinpaste send --once ...         one-time clip: hidden, destroyed after the first copy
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
commands[command](args).catch((e) => fail(e.message));
