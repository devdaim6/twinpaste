// End-to-end test of the tray app: a real local server, the real web app inside
// Electron, and a second device joining the same device-to-device mesh from Node.
// The clipboard is a pretend one (TWINPASTE_TEST=1), so your real clipboard is never
// touched and no tray icon appears.
//
//   npm test           (from desktop/, after npm install)
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateVaultKey, deriveVault, formatVaultKey } from '../../web/crypto.js';
import { VaultClient } from '../../web/vault-client.js';
import { Direct, toWire, LOCAL_TTL_MS } from '../../web/direct.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');
const electron = createRequire(import.meta.url)('electron');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const temp = (p) => mkdtempSync(join(tmpdir(), p));
const port = 8700 + Math.floor(Math.random() * 200);
const BASE = `http://127.0.0.1:${port}`;
const cleanup = [];
let failed = false;

async function until(check, ms, what) {
  const t = Date.now();
  while (Date.now() - t < ms) {
    if (check()) return;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function main() {
  // Server
  const state = temp('twinpaste-desktop-test-');
  const server = spawn('npx', ['wrangler', 'dev', '--port', String(port), '--ip', '127.0.0.1', '--persist-to', state,
    '--var', 'MAX_VAULTS:2', '--log-level', 'warn'], { cwd: root, stdio: 'ignore', detached: true });
  cleanup.push(() => { try { process.kill(-server.pid); } catch { /* gone */ } rmSync(state, { recursive: true, force: true }); });
  for (let i = 0; i < 120; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) break; } catch { /* starting */ }
    await sleep(500);
  }

  const key = generateVaultKey();
  const creds = await deriveVault(key);
  await new VaultClient({ base: BASE, ...creds }).createVault();

  // The other device: joins the mesh straight from Node.
  const phone = new VaultClient({ base: BASE, ...creds, device: 'Phone' });
  const got = [];
  let ws;
  const mesh = new Direct({
    key: () => phone.key(),
    send: (m) => ws?.readyState === 1 && ws.send(JSON.stringify(m)),
    hasFile: () => null,
    readChunk: async () => { throw new Error('no files'); },
    onMessage: (from, m) => { if (m.t === 'clips') for (const c of m.items || []) got.push(c.header.text); },
  });
  ws = phone.socket();
  ws.onmessage = (e) => { if (e.data !== 'pong') mesh.onSocket(JSON.parse(e.data)); };
  cleanup.push(() => ws.close());
  await until(() => mesh.me, 10000, 'the phone to connect');

  // The tray app
  const data = temp('twinpaste-desktop-data-');
  const events = [];
  const app = spawn(electron, ['--no-sandbox', '.'], {
    cwd: join(here, '..'),
    env: { ...process.env, TWINPASTE_TEST: '1', TWINPASTE_USER_DATA: data, TWINPASTE_LINK: `${BASE}/#k=${formatVaultKey(key)}` },
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  cleanup.push(() => { app.kill(); rmSync(data, { recursive: true, force: true }); });
  let out = '';
  app.stdout.on('data', (d) => {
    out += d;
    let i;
    while ((i = out.indexOf('\n')) >= 0) {
      try { events.push(JSON.parse(out.slice(0, i))); } catch { /* electron noise */ }
      out = out.slice(i + 1);
    }
  });
  const tell = (m) => app.stdin.write(JSON.stringify(m) + '\n');
  const saw = (pred) => events.some(pred);

  const test = async (name, fn) => {
    try {
      await fn();
      console.log(`  ✓ ${name}`);
    } catch (e) {
      failed = true;
      console.log(`  ✗ ${name}\n    ${e.message}`);
    }
  };

  console.log('Twinpaste desktop, against', BASE);
  await test('opens the vault from a pairing link and connects', async () => {
    await until(() => saw((e) => e.ready), 60000, 'the app to connect');
    await until(() => mesh.peers.size > 0, 10000, 'the phone to see the desktop');
  });

  await test('runs its own bundled copy of the app, which can only reach your server', async () => {
    tell({ probe: true });
    await until(() => saw((e) => e.probe), 5000, 'the probe');
    const { probe } = events.find((e) => e.probe);
    assert.ok(probe.href.startsWith('twinpaste://app/'), `loaded from ${probe.href}`);
    assert.equal(probe.server, BASE);
    assert.equal(probe.blocked, true, 'a request to another site must be blocked');
  });

  await test('what you copy goes to your other devices', async () => {
    tell({ copy: 'copied on the laptop' });
    await until(() => got.includes('copied on the laptop'), 8000, 'the phone to receive it');
    assert.ok(saw((e) => e.sent === 'copied on the laptop'));
  });

  await test('a password manager copy is never sent', async () => {
    tell({ copySecret: 'hunter2-secret' });
    await until(() => saw((e) => e.skipped === 'secret'), 5000, 'the copy to be skipped');
    await sleep(1500);
    assert.ok(!got.includes('hunter2-secret'));
  });

  await test('a clip from another device lands on the clipboard, with a notification', async () => {
    const now = Date.now();
    const clip = { id: crypto.randomUUID(), created: now, expires: now + LOCAL_TTL_MS, pinned: false, pinAt: 0,
      header: { v: 1, kind: 'text', text: 'sent from the phone', direct: true, from: 'Phone', at: now } };
    await mesh.post('*', { t: 'clips', items: [toWire(clip)] });
    await until(() => saw((e) => e.clipboard === 'sent from the phone'), 8000, 'the clipboard to update');
    assert.ok(saw((e) => e.notify && e.notify.title === 'From Phone'));
  });

  await test("a received clip isn't sent back", async () => {
    await sleep(1500);
    assert.ok(!saw((e) => e.sent === 'sent from the phone'));
  });

  await test('the "copy latest clip" shortcut puts the newest clip on the clipboard', async () => {
    tell({ copy: 'something else' });
    await until(() => saw((e) => e.sent === 'something else'), 8000, 'the copy to be sent');
    const before = events.length;
    tell({ latest: true });
    await until(() => events.slice(before).some((e) => e.clipboard), 5000, 'the latest clip');
    assert.equal(events.slice(before).find((e) => e.clipboard).clipboard, 'something else');
  });

  tell({ quit: true });
}

main()
  .catch((e) => { failed = true; console.error(e); })
  .finally(() => {
    for (const fn of cleanup.reverse()) { try { fn(); } catch { /* best effort */ } }
    console.log(failed ? '\nFAILED' : '\nall passed');
    process.exit(failed ? 1 : 0);
  });
