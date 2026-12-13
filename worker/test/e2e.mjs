// End-to-end tests: real Worker + Durable Objects (via wrangler dev), real crypto, real client.
//
//   npm test                    starts a throwaway local server, runs everything, stops it
//   npm test -- https://host    runs against a server you already have running
//                               (needs MAX_VAULTS >= 2 and MIN_TTL_SECONDS=2 for every test to pass)
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Direct, cleanTextClip, cleanGone, LOCAL_TTL_MS } from '../../web/direct.js';
import {
  generateVaultKey, deriveVault, importAesKey, encryptClip, encryptChunk, decryptChunk, createLinkOffer, linkFingerprint,
} from '../../web/crypto.js';
import {
  VaultClient, ApiError, serverInfo, takeLink, parsePairing, parseLinkRequest, pairingLink, linkRequestUrl,
  CHUNK_BYTES, MAX_FILE_BYTES,
} from '../../web/vault-client.js';

const here = dirname(fileURLToPath(import.meta.url));
let BASE = process.argv[2];
let server = null;
let stateDir = null;

async function startServer() {
  const port = 8800 + Math.floor(Math.random() * 100);
  stateDir = mkdtempSync(join(tmpdir(), 'twinpaste-test-'));
  server = spawn(
    'npx',
    ['wrangler', 'dev', '--port', String(port), '--ip', '127.0.0.1', '--persist-to', stateDir,
      '--var', 'MAX_VAULTS:2', '--var', 'MIN_TTL_SECONDS:2', '--log-level', 'warn'],
    { cwd: join(here, '..', '..'), stdio: ['ignore', 'ignore', 'inherit'], detached: true }
  );
  BASE = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`${BASE}/api/health`)).ok) return;
    } catch { /* not up yet */ }
    await sleep(500);
  }
  throw new Error('wrangler dev did not start');
}

function stopServer() {
  if (server) {
    try { process.kill(-server.pid, 'SIGTERM'); } catch { /* already gone */ }
  }
  if (stateDir) rmSync(stateDir, { recursive: true, force: true });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log('  ✓', name);
  } catch (e) {
    console.log('  ✗', name);
    throw e;
  }
}

async function rejectsWith(promise, code) {
  try {
    await promise;
  } catch (e) {
    assert.ok(e instanceof ApiError, `expected ApiError, got ${e}`);
    assert.equal(e.code, code, `expected code ${code}, got ${e.code} (${e.message})`);
    return e;
  }
  assert.fail(`expected rejection with code ${code}`);
}

async function raw(secret, path, init = {}) {
  const headers = { ...(init.headers || {}) };
  if (secret) headers.Authorization = `Vault ${secret}`;
  return fetch(BASE + path, { ...init, headers });
}

const postJson = (secret, body) =>
  raw(secret, '/api/clips', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

async function main() {
  if (!BASE) await startServer();
  console.log(`Twinpaste e2e against ${BASE}\n`);

  const keyA = generateVaultKey();
  const credsA = await deriveVault(keyA);
  // The second device types the key sloppily: lowercase, spaces, O for 0.
  const credsA2 = await deriveVault(keyA.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o'));
  const aes = await importAesKey(credsA.aes);
  const laptop = new VaultClient({ base: BASE, ...credsA, device: 'Laptop' });
  const phone = new VaultClient({ base: BASE, ...credsA2, device: 'Phone' });
  const other = new VaultClient({ base: BASE, ...(await deriveVault(generateVaultKey())), device: 'Other' });
  const third = new VaultClient({ base: BASE, ...(await deriveVault(generateVaultKey())), device: 'Third' });

  await test('a fresh server is unclaimed and reports its limits', async () => {
    const info = await serverInfo(BASE);
    assert.equal(info.claimed, false);
    assert.equal(info.canCreate, true);
    assert.equal(info.limits.maxFile, MAX_FILE_BYTES);
    assert.equal(info.limits.chunk, CHUNK_BYTES);
  });

  await test('requests without a valid credential are refused', async () => {
    assert.equal((await raw(null, '/api/clips')).status, 401);
    assert.equal((await raw('too-short', '/api/clips')).status, 401);
  });

  await test('a key that was never set up is reported as no_vault', async () => {
    assert.equal(await laptop.exists(), false);
    await rejectsWith(laptop.list(), 'no_vault');
  });

  await test('creating a vault claims the server; creating it again is a no-op', async () => {
    assert.equal((await laptop.createVault()).created, true);
    assert.equal((await phone.createVault()).created, false); // same key, so same vault
    assert.equal((await serverInfo(BASE)).claimed, true);
  });

  await test('once MAX_VAULTS is reached, nobody else can create a vault', async () => {
    await other.createVault(); // the test server allows 2
    await rejectsWith(third.createVault(), 'server_full');
    assert.equal((await serverInfo(BASE)).canCreate, false);
  });

  const secret = `hunter2 ✓ ${Date.now()}`;
  let textClip;
  await test('text sent from one device is decrypted on the other', async () => {
    textClip = await laptop.sendText(secret);
    const { clips } = await phone.list();
    const got = clips.find((c) => c.id === textClip.id);
    assert.equal(got.header.text, secret);
    assert.equal(got.header.from, 'Laptop');
  });

  await test('the server only ever sees ciphertext', async () => {
    const body = await (await raw(credsA.secret, '/api/clips?rev=0')).text();
    assert.ok(!body.includes('hunter2'));
  });

  await test('rev-based sync returns only what changed', async () => {
    const first = await phone.list();
    const again = await phone.list(first.rev);
    assert.equal(again.clips.length, 0);
    assert.equal(again.index.size, first.index.size);
    await laptop.sendText('newer');
    const later = await phone.list(first.rev);
    assert.deepEqual(later.clips.map((c) => c.header.text), ['newer']);
  });

  await test('other vaults see nothing and cannot delete our clips', async () => {
    assert.equal((await other.list()).clips.length, 0);
    await other.remove(textClip.id);
    assert.ok((await phone.list()).index.has(textClip.id));
  });

  const big = new Uint8Array(3.5 * CHUNK_BYTES);
  for (let i = 0; i < big.length; i += 65536) crypto.getRandomValues(big.subarray(i, i + 65536));
  let fileClip;
  await test('a 3.5 MB file uploads in encrypted chunks and downloads intact', async () => {
    let progress = 0;
    fileClip = await laptop.sendFile({ name: 'photo.bin', mime: 'application/octet-stream', bytes: big }, {
      onProgress: (p) => { progress = p; },
    });
    assert.equal(progress, 1);
    const got = (await phone.list()).clips.find((c) => c.id === fileClip.id);
    assert.equal(got.header.chunks, 4);
    assert.equal(got.header.size, big.length);
    assert.deepEqual(await phone.download(got), big);
  });

  await test('chunks are bound to their position: moving one fails to decrypt', async () => {
    const res = await raw(credsA.secret, `/api/blobs/${fileClip.id}/1`);
    const chunk1 = new Uint8Array(await res.arrayBuffer());
    await assert.rejects(decryptChunk(aes, fileClip.id, 0, 4, chunk1));
    await assert.rejects(decryptChunk(aes, fileClip.id, 1, 5, chunk1));
    assert.equal((await decryptChunk(aes, fileClip.id, 1, 4, chunk1)).length, CHUNK_BYTES);
  });

  await test('a clip cannot be published before all its chunks arrive', async () => {
    const id = crypto.randomUUID();
    const sealed = await encryptChunk(aes, id, 0, 2, new Uint8Array(100));
    assert.equal((await raw(credsA.secret, `/api/blobs/${id}/0`, { method: 'PUT', body: sealed })).status, 200);
    const ct = await encryptClip(aes, id, { v: 1, kind: 'file', name: 'x', mime: 'x/x', size: 200, chunks: 2 });
    const res = await postJson(credsA.secret, { id, ct, chunks: 2 });
    assert.equal(res.status, 409);
    assert.equal((await res.json()).code, 'incomplete');
    await raw(credsA.secret, `/api/blobs/${id}`, { method: 'DELETE' });
  });

  // A client whose uploads are slow, and which counts its requests.
  const watched = (creds, { delayPuts = 0 } = {}) => {
    const seen = { PUT: 0, GET: 0 };
    const client = new VaultClient({
      base: BASE, ...creds, device: 'Watched',
      fetch: async (url, init = {}) => {
        const method = init.method || 'GET';
        if (String(url).includes('/api/blobs/') && /\/\d+$/.test(String(url))) seen[method] = (seen[method] || 0) + 1;
        if (method === 'PUT' && delayPuts) {
          // A slow link: the wait is part of the request, so cancelling cuts it short like a real one.
          await new Promise((resolve, reject) => {
            const t = setTimeout(resolve, delayPuts);
            init.signal?.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Cancelled', 'AbortError')); }, { once: true });
          });
        }
        return fetch(url, init);
      },
    });
    return { client, seen };
  };

  await test('a file streams: another device downloads it while it is still uploading', async () => {
    const { client: slow } = watched(credsA, { delayPuts: 300 });
    let published;
    const ready = new Promise((r) => { published = r; });
    const upload = slow.sendFile({ name: 'live.bin', mime: 'application/octet-stream', bytes: big }, { onPublished: published });
    const early = await ready;
    const seenEarly = (await phone.list()).clips.find((c) => c.id === early.id);
    assert.ok(seenEarly, 'the clip is listed before the upload finishes');
    assert.equal(seenEarly.uploading, true);
    const [sent, got] = await Promise.all([upload, phone.download(seenEarly)]);
    assert.equal(sent.id, early.id);
    assert.deepEqual(got, big);
    const after = (await phone.list()).clips.find((c) => c.id === early.id);
    assert.equal(after.uploading, false);
    await laptop.remove(early.id);
  });

  await test('an interrupted upload resumes without sending what already arrived', async () => {
    const id = crypto.randomUUID();
    const header = { kind: 'file', name: 'resume.bin', mime: 'application/octet-stream', size: big.length, chunks: 4 };
    await laptop.post(header, { id, chunks: 4, streaming: true });
    for (const i of [0, 1]) {
      const sealed = await encryptChunk(aes, id, i, 4, big.subarray(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES));
      assert.equal((await raw(credsA.secret, `/api/blobs/${id}/${i}`, { method: 'PUT', body: sealed })).status, 200);
    }
    const { client, seen } = watched(credsA);
    await client.sendFile({ name: 'resume.bin', mime: 'application/octet-stream', blob: new Blob([big]) }, { id });
    assert.equal(seen.PUT, 2, 'only the two missing chunks were sent');
    const got = (await phone.list()).clips.find((c) => c.id === id);
    assert.deepEqual(await phone.download(got), big);
    await laptop.remove(id);
  });

  await test('cancelling an upload removes it everywhere and stops downloads waiting for it', async () => {
    const { client: slow } = watched(credsA, { delayPuts: 3000 });
    const stop = new AbortController();
    let published;
    const ready = new Promise((r) => { published = r; });
    const upload = slow.sendFile({ name: 'cancel.bin', bytes: big }, { onPublished: published, signal: stop.signal });
    const clip = await ready;
    const listed = (await phone.list()).clips.find((c) => c.id === clip.id);
    const download = phone.download(listed);
    await sleep(600);
    stop.abort();
    await assert.rejects(upload, { name: 'AbortError' });
    await assert.rejects(download, /cancelled/);
    await sleep(200);
    assert.ok(!(await phone.list()).index.has(clip.id), 'the clip is gone');
  });

  await test('a download resumes from the chunks it already has', async () => {
    const kept = new Map();
    for (const i of [0, 1]) kept.set(i, new Uint8Array(await (await raw(credsA.secret, `/api/blobs/${fileClip.id}/${i}`)).arrayBuffer()));
    const { client, seen } = watched(credsA2);
    const got = (await client.list()).clips.find((c) => c.id === fileClip.id);
    const bytes = await client.download(got, { store: { get: (i) => kept.get(i), put: (i, b) => { kept.set(i, b); } } });
    assert.deepEqual(bytes, big);
    assert.equal(seen.GET, 2, 'only the two missing chunks were fetched');
  });

  await test('oversized chunks, envelopes and files are refused', async () => {
    const id = crypto.randomUUID();
    const tooBig = new Uint8Array(CHUNK_BYTES + 1000);
    assert.equal((await raw(credsA.secret, `/api/blobs/${id}/0`, { method: 'PUT', body: tooBig })).status, 413);
    assert.equal((await postJson(credsA.secret, { ct: 'A'.repeat(1_500_000) })).status, 413);
    await rejectsWith(laptop.sendFile({ name: 'huge', bytes: new Uint8Array(MAX_FILE_BYTES + 1) }), 'too_large');
  });

  await test('a header moved onto another clip id fails to decrypt', async () => {
    const victimId = crypto.randomUUID();
    const ct = await encryptClip(aes, victimId, { v: 1, kind: 'text', text: 'original', from: 'Laptop' });
    const moved = await (await postJson(credsA.secret, { id: crypto.randomUUID(), ct })).json();
    const got = (await phone.list()).clips.find((c) => c.id === moved.id);
    assert.equal(got.error, true);
    assert.equal(got.header, null);
    await laptop.remove(moved.id);
  });

  await test('received file names and types are sanitized', async () => {
    const c = await laptop.post({ kind: 'file', name: '../../etc/pass\u0000wd', mime: 'text/html;<script>', size: 1, chunks: 1 }, {});
    // (published without chunks on purpose: only the header matters here)
    const got = (await phone.list()).clips.find((x) => x.id === c.id);
    assert.ok(!/[\\/\u0000]/.test(got.header.name), got.header.name);
    assert.equal(got.header.mime, 'application/octet-stream');
    await laptop.remove(c.id);
  });

  await test('pinning shows up on every device', async () => {
    const r = await phone.pin(textClip.id, true);
    assert.equal(r.pinned, true);
    assert.equal((await laptop.list()).index.get(textClip.id).pinned, true);
    await laptop.pin(textClip.id, false);
    assert.equal((await phone.list()).index.get(textClip.id).pinned, false);
  });

  await test('clips expire on time; pinned clips do not', async () => {
    const post = async (text) => {
      const id = crypto.randomUUID();
      const ct = await encryptClip(aes, id, { v: 1, kind: 'text', text, from: 'test' });
      return (await (await postJson(credsA.secret, { id, ct, ttl: 2 })).json()).id;
    };
    const fleeting = await post('gone soon');
    const kept = await post('kept');
    await laptop.pin(kept, true);
    await sleep(4500);
    const { index } = await phone.list();
    assert.equal(index.has(fleeting), false, 'expired clip should be gone');
    assert.equal(index.has(kept), true, 'pinned clip should survive');
    await laptop.remove(kept);
  });

  await test('one-time clips are flagged inside the encryption and expire within 10 minutes', async () => {
    const c = await laptop.sendText('otp 123456', { once: true });
    const got = (await phone.list()).clips.find((x) => x.id === c.id);
    assert.equal(got.header.once, true);
    assert.ok(got.expires - got.created <= 600_000 + 1000);
    await phone.remove(c.id);
  });

  await test('very long text is sent as a .txt file', async () => {
    const long = 'x'.repeat(1_200_000);
    const c = await laptop.sendText(long);
    assert.equal(c.header.kind, 'file');
    assert.match(c.header.name, /\.txt$/);
    const got = (await phone.list()).clips.find((x) => x.id === c.id);
    assert.equal(new TextDecoder().decode(await phone.download(got)), long);
    await laptop.remove(c.id);
  });

  await test('the WebSocket pushes a new rev the moment something changes', async () => {
    const ws = phone.socket();
    const messages = [];
    ws.onmessage = (e) => messages.push(e.data);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = () => reject(new Error('socket failed to open'));
    });
    await sleep(300);
    const before = messages.length;
    const start = Date.now();
    await laptop.sendText('live!');
    while (messages.length === before && Date.now() - start < 3000) await sleep(20);
    assert.ok(messages.length > before, 'no push received');
    assert.ok(JSON.parse(messages.at(-1)).rev > 0);
    ws.send('ping');
    const t = Date.now();
    while (!messages.includes('pong') && Date.now() - t < 2000) await sleep(20);
    assert.ok(messages.includes('pong'), 'keep-alive not answered');
    ws.close();
  });

  await test('online devices see each other and can pass sealed setup messages', async () => {
    const open = (client) => new Promise((resolve, reject) => {
      const ws = client.socket();
      const inbox = [];
      ws.onmessage = (e) => { if (e.data !== 'pong') inbox.push(JSON.parse(e.data)); };
      ws.onopen = () => resolve({ ws, inbox });
      ws.onerror = () => reject(new Error('socket failed'));
    });
    const until = async (fn) => { const t = Date.now(); while (!fn() && Date.now() - t < 3000) await sleep(20); assert.ok(fn()); };
    const a = await open(laptop);
    await until(() => a.inbox.some((m) => m.peer));
    const aId = a.inbox.find((m) => m.peer).peer;
    const b = await open(phone);
    await until(() => b.inbox.some((m) => m.peer));
    const hello = b.inbox.find((m) => m.peer);
    assert.ok(hello.peers.includes(aId), 'the new device learns who is online');
    await until(() => a.inbox.some((m) => m.joined === hello.peer));
    b.ws.send(JSON.stringify({ to: aId, sig: 'c2VhbGVk' }));
    await until(() => a.inbox.some((m) => m.sig === 'c2VhbGVk'));
    assert.equal(a.inbox.find((m) => m.sig).from, hello.peer, 'the server stamps the sender');
    b.ws.close();
    await until(() => a.inbox.some((m) => m.left === hello.peer));
    a.ws.close();
  });

  await test('a direct file stores only its header; a device can ask for it to be uploaded', async () => {
    const offered = await laptop.offerFile({ name: 'direct.bin', mime: 'application/octet-stream', size: big.length });
    let seen = (await phone.list()).clips.find((c) => c.id === offered.id);
    assert.equal(seen.header.direct, true);
    assert.equal(seen.stored, false);
    assert.equal((await raw(credsA.secret, `/api/blobs/${offered.id}/0`)).status, 404, 'nothing on the server');
    await phone.want(offered.id);
    assert.equal((await laptop.list()).clips.find((c) => c.id === offered.id).wanted, true);
    await laptop.relay(offered.id, 4);
    await laptop.sendFile({ name: 'direct.bin', mime: 'application/octet-stream', bytes: big }, { id: offered.id });
    seen = (await phone.list()).clips.find((c) => c.id === offered.id);
    assert.equal(seen.stored, true);
    assert.deepEqual(await phone.download(seen), big);
    await laptop.remove(offered.id);
  });

  await test('TURN credentials are off unless configured, and need a vault credential', async () => {
    assert.deepEqual(await laptop.iceServers(), []);
    assert.equal((await fetch(`${BASE}/api/turn`)).status, 401);
  });

  await test('device-to-device clips are rebuilt from known fields with sane values', () => {
    const now = Date.now();
    const id = crypto.randomUUID();
    const ok = { id, created: now, expires: now + 1000, pinned: false, pinAt: 0, header: { kind: 'text', text: 'hi', from: 'Phone', evil: '<img>' } };
    const c = cleanTextClip(ok, now);
    assert.deepEqual(Object.keys(c.header).sort(), ['direct', 'from', 'kind', 'text', 'v'], 'unknown header fields are dropped');
    assert.equal(cleanTextClip({ ...ok, created: 1e300 }, now), null, 'a date far in the future is refused');
    assert.equal(cleanTextClip({ ...ok, created: 5 }, now), null, 'and one before 2020');
    assert.equal(cleanTextClip({ ...ok, id: '-'.repeat(36) }, now), null, 'ids must be real UUIDs');
    assert.equal(cleanTextClip({ ...ok, header: { ...ok.header, once: 'yes' } }, now), null);
    assert.equal(cleanTextClip({ ...ok, pinAt: 1e308 }, now).pinAt, 0, 'a pin time in the far future is ignored');
    assert.ok(cleanTextClip({ ...ok, expires: 1e300 }, now).expires <= now + LOCAL_TTL_MS, "nobody can stretch a clip's life");
    assert.deepEqual(cleanGone([[id, 1e300], ['x', now + 5], [crypto.randomUUID(), 1], 'junk'], now), [[id, now + LOCAL_TTL_MS]]);
  });

  await test('replayed or stale sealed messages are ignored', () => {
    const d = new Direct({ key: async () => null, send: () => {} });
    const m = { t: 'sync', ts: Date.now(), n: crypto.randomUUID() };
    assert.equal(d.replayed(m), false);
    assert.equal(d.replayed(m), true, 'the same message twice');
    assert.equal(d.replayed({ t: 'sync', ts: Date.now() - 10 * 60 * 1000, n: crypto.randomUUID() }), true, 'ten minutes old');
    assert.equal(d.replayed({ t: 'sync', n: crypto.randomUUID() }), true, 'no timestamp');
  });

  await test('only a clip announced as a direct file can be turned into an upload', async () => {
    const text = await laptop.sendText('plain text clip');
    await rejectsWith(laptop.relay(text.id, 1), 'not_offered');
    await laptop.remove(text.id);
  });

  await test('the WebSocket refuses a bad credential', async () => {
    const ws = new WebSocket(BASE.replace(/^http/, 'ws') + '/api/ws', ['twinpaste', 'x'.repeat(43)]);
    const opened = await new Promise((resolve) => {
      ws.onopen = () => resolve(true);
      ws.onerror = () => resolve(false);
      ws.onclose = () => resolve(false);
    });
    assert.equal(opened, false);
  });

  await test('a new device is linked by QR; the payload only opens for that device', async () => {
    const offer = await createLinkOffer();
    const url = linkRequestUrl(BASE, offer.code);
    const fp = await linkFingerprint(offer.code);
    assert.match(fp, /^[0-9A-Z]{4} [0-9A-Z]{4}$/, '8 characters, 40 bits');
    assert.equal(await linkFingerprint(parseLinkRequest(url).code), fp, 'both screens show the same code');
    assert.notEqual(await linkFingerprint((await createLinkOffer()).code), fp);
    assert.equal(parseLinkRequest(url).code, offer.code);
    assert.equal(await takeLink(BASE, offer), null); // nothing yet
    await laptop.answerLink(parseLinkRequest(url).code, { key: keyA });
    await rejectsWith(phone.answerLink(offer.code, { key: keyA }), 'link_taken'); // first answer wins
    assert.equal((await takeLink(BASE, offer)).key, keyA);
    assert.equal(await takeLink(BASE, offer), null, 'link messages are one-shot');
    // Someone else holding a different private key can't open a message meant for this offer.
    const intruder = await createLinkOffer();
    await laptop.answerLink(offer.code, { key: keyA });
    await assert.rejects(takeLink(BASE, { ...intruder, channel: offer.channel }));
  });

  await test('only devices in a vault can answer link requests', async () => {
    const outsider = new VaultClient({ base: BASE, ...(await deriveVault(generateVaultKey())) });
    const offer = await createLinkOffer();
    await rejectsWith(outsider.answerLink(offer.code, { key: 'nope' }), 'no_vault');
  });

  await test('pairing links round-trip', () => {
    const link = pairingLink('https://clip.example.dev/', keyA);
    assert.equal(link, `https://clip.example.dev/#k=${keyA}`);
    assert.deepEqual(parsePairing(link), { key: keyA, server: 'https://clip.example.dev' });
    assert.equal(parsePairing(keyA.toLowerCase()).key, keyA);
    assert.equal(parsePairing('hello'), null);
  });

  await test('keeps only the newest 100 clips per vault; pinned ones survive', async () => {
    await laptop.wipe();
    const keep = await laptop.sendText('pinned forever');
    await laptop.pin(keep.id, true);
    for (let i = 0; i < 105; i++) await laptop.sendText(`n${i}`);
    const { clips, index } = await phone.list();
    assert.equal(index.size, 100);
    const texts = clips.map((c) => c.header.text);
    assert.ok(texts.includes('pinned forever'));
    assert.ok(texts.includes('n104'));
    assert.ok(!texts.includes('n0'));
  });

  await test('vault stats', async () => {
    const info = await laptop.vaultInfo();
    assert.equal(info.clips, 100);
    assert.equal(info.pinned, 1);
    assert.ok(info.bytes > 0);
  });

  await test('CORS preflight allows the Android app', async () => {
    const res = await fetch(`${BASE}/api/clips`, { method: 'OPTIONS' });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.match(res.headers.get('access-control-allow-headers'), /Authorization/);
  });

  await test('wiping clears every clip for every device', async () => {
    await phone.wipe();
    assert.equal((await laptop.list()).index.size, 0);
  });

  await test('deleting the vault frees the server and disconnects devices', async () => {
    const ws = phone.socket();
    await new Promise((r) => { ws.onopen = r; });
    const closed = new Promise((r) => { ws.onclose = (e) => r(e.code); });
    await laptop.deleteVault();
    assert.equal(await closed, 4001);
    await rejectsWith(phone.list(), 'no_vault');
    assert.equal((await serverInfo(BASE)).canCreate, true);
  });

  console.log(`\n${passed} passed`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(stopServer);
