// Vault: one Durable Object per vault. It stores that vault's encrypted clips
// and file chunks in its own SQLite database and pushes "something changed"
// pokes to every connected device over hibernating WebSockets.
//
// It never sees plaintext or the AES key: `ct` and chunk `data` are ciphertext.
import { DurableObject } from 'cloudflare:workers';
import { LIMITS, UUID, json, err, readBody, readJson, ttlDays, minTtlSeconds, publicLimits } from './util.js';

const B64 = /^[A-Za-z0-9+/]+=*$/;
const LIVE = '(pinned = 1 OR expires > ?)'; // a clip is visible while pinned or unexpired
const UNCLAIMED = 'clip NOT IN (SELECT id FROM clips)'; // chunks sent before their clip was published (older clients)
const STREAMING = 'uploading = 1';
// The latest of: the clip's creation, being asked to relay, or its last chunk.
const LAST_ACTIVITY = 'MAX(clips.created, clips.touched, COALESCE((SELECT MAX(created) FROM chunks WHERE clip = clips.id), 0))'; // a file clip published up front whose chunks are still arriving

export class Vault extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.ready = undefined; // does this vault exist? (decided lazily, without writing anything)
    this.rev = 0; // bumped on every change; clients sync with ?rev=
    // Keep-alives are answered by the runtime without waking (or billing) the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  // Lifecycle

  exists() {
    if (this.ready === undefined) {
      this.ready = this.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'clips'").toArray().length > 0;
      if (this.ready) {
        this.rev = Number(this.sql.exec("SELECT v FROM meta WHERE k = 'rev'").toArray()[0]?.v) || 0;
        this.migrate();
      }
    }
    return this.ready;
  }

  /** Vaults created before files could stream lack the `uploading` column. */
  migrate() {
    const cols = this.sql.exec('PRAGMA table_info(clips)').toArray().map((c) => c.name);
    if (!cols.includes('uploading')) this.sql.exec('ALTER TABLE clips ADD COLUMN uploading INTEGER NOT NULL DEFAULT 0');
    if (!cols.includes('wanted')) this.sql.exec('ALTER TABLE clips ADD COLUMN wanted INTEGER NOT NULL DEFAULT 0');
    if (!cols.includes('offered')) this.sql.exec('ALTER TABLE clips ADD COLUMN offered INTEGER NOT NULL DEFAULT 0');
    if (!cols.includes('touched')) this.sql.exec('ALTER TABLE clips ADD COLUMN touched INTEGER NOT NULL DEFAULT 0');
  }

  registry() {
    return this.env.REGISTRY.get(this.env.REGISTRY.idFromName('registry'));
  }

  async create(vaultId) {
    if (this.exists()) return json({ ok: true, created: false });
    const claim = await this.registry().fetch('https://registry/claim', { method: 'POST', body: JSON.stringify({ id: vaultId }) });
    if (!claim.ok) return err(403, 'This server already has a vault. Join it with its key or QR code.', 'server_full');
    this.sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v)');
    this.sql.exec(`CREATE TABLE IF NOT EXISTS clips (
      id TEXT PRIMARY KEY,
      rev INTEGER NOT NULL,
      ct TEXT NOT NULL,
      size INTEGER NOT NULL,
      created INTEGER NOT NULL,
      expires INTEGER NOT NULL,
      pinned INTEGER NOT NULL DEFAULT 0,
      chunks INTEGER NOT NULL DEFAULT 0,
      blob INTEGER NOT NULL DEFAULT 0,
      uploading INTEGER NOT NULL DEFAULT 0,
      wanted INTEGER NOT NULL DEFAULT 0,
      offered INTEGER NOT NULL DEFAULT 0,
      touched INTEGER NOT NULL DEFAULT 0)`);
    this.sql.exec('CREATE INDEX IF NOT EXISTS clips_rev ON clips (rev)');
    // `size` sits before `data` so totals can be read without touching the megabyte blobs.
    this.sql.exec(`CREATE TABLE IF NOT EXISTS chunks (
      clip TEXT NOT NULL,
      idx INTEGER NOT NULL,
      size INTEGER NOT NULL,
      created INTEGER NOT NULL,
      data BLOB NOT NULL,
      PRIMARY KEY (clip, idx))`);
    this.sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('rev', 0)");
    this.ready = true;
    this.rev = 0;
    return json({ ok: true, created: true }, 201);
  }

  async destroy(vaultId) {
    for (const ws of this.ctx.getWebSockets()) {
      try { ws.close(4001, 'vault deleted'); } catch { /* already gone */ }
    }
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    this.ready = false;
    this.rev = 0;
    await this.registry().fetch('https://registry/release', { method: 'POST', body: JSON.stringify({ id: vaultId }) });
    return json({ ok: true });
  }

  info() {
    const s = this.sql.exec('SELECT COUNT(*) AS clips, COALESCE(SUM(size + blob), 0) AS bytes, COALESCE(SUM(pinned), 0) AS pinned FROM clips').one();
    return json({ ok: true, clips: s.clips, bytes: s.bytes, pinned: s.pinned, devices: this.ctx.getWebSockets().length, limits: publicLimits(this.env) });
  }

  // Routing

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '');
    const method = request.method;
    const vaultId = request.headers.get('X-Vault-Id');

    if (path === '/api/vault') {
      if (method === 'POST') return this.create(vaultId);
      if (!this.exists()) return noVault();
      if (method === 'GET') return this.info();
      if (method === 'DELETE') return this.destroy(vaultId);
      return err(405, 'method not allowed');
    }

    if (!this.exists()) return noVault();

    if (path === '/api/ws') return this.connect(request);

    if (path === '/api/clips') {
      if (method === 'GET') return this.list(Math.max(0, Number(url.searchParams.get('rev')) || 0));
      if (method === 'POST') return this.add(request);
      if (method === 'DELETE') return this.wipe();
      return err(405, 'method not allowed');
    }

    const clip = /^\/api\/clips\/([0-9a-f-]{36})$/.exec(path);
    if (clip && UUID.test(clip[1])) {
      if (method === 'DELETE') return this.removeClip(clip[1]);
      if (method === 'PATCH') return this.patch(request, clip[1]);
      return err(405, 'method not allowed');
    }

    const blob = /^\/api\/blobs\/([0-9a-f-]{36})(?:\/(\d{1,3}))?$/.exec(path);
    if (blob && UUID.test(blob[1])) {
      if (blob[2] === undefined) {
        if (method === 'DELETE') return this.abortUpload(blob[1]);
        if (method === 'GET') return this.storedChunks(blob[1]);
        return err(405, 'method not allowed');
      }
      const idx = Number(blob[2]);
      if (idx >= LIMITS.maxChunks) return err(400, 'chunk index out of range');
      if (method === 'PUT') return this.putChunk(request, blob[1], idx);
      if (method === 'GET') return this.getChunk(blob[1], idx);
      return err(405, 'method not allowed');
    }

    return err(404, 'not found');
  }

  // Clips

  list(since) {
    const now = Date.now();
    if (since > this.rev) since = 0; // the client is ahead of us (server was reset): send everything
    const index = this.sql.exec(`SELECT id, pinned, expires FROM clips WHERE ${LIVE}`, now).toArray();
    const fresh = since < this.rev
      ? this.sql.exec(`SELECT id, ct, created, expires, pinned, chunks, blob, uploading, wanted,
          CASE WHEN uploading = 1 THEN (SELECT COUNT(*) FROM chunks WHERE clip = clips.id) ELSE chunks END AS have
          FROM clips WHERE rev > ? AND ${LIVE} ORDER BY created DESC`, since, now).toArray()
      : [];
    return json({
      rev: this.rev,
      now,
      // Every live clip, so clients can drop deleted ones and pick up pin changes cheaply.
      index: index.map((r) => [r.id, r.pinned, r.expires]),
      clips: fresh,
    });
  }

  async add(request) {
    const parsed = await readJson(request, 2_000_000);
    if (parsed.tooLarge) return err(413, 'clip too large');
    if (parsed.invalid || !parsed.value || typeof parsed.value !== 'object') return err(400, 'invalid JSON');
    const body = parsed.value;

    const ct = body.ct;
    if (typeof ct !== 'string' || ct.length < 40 || !B64.test(ct)) return err(400, 'ct must be base64 ciphertext');
    if (ct.length > LIMITS.maxEnvelopeChars) return err(413, 'clip too large');

    const id = body.id === undefined ? crypto.randomUUID() : body.id;
    if (typeof id !== 'string' || !UUID.test(id)) return err(400, 'bad id');

    const chunks = body.chunks === undefined ? 0 : body.chunks;
    if (!Number.isInteger(chunks) || chunks < 0 || chunks > LIMITS.maxChunks) return err(400, 'bad chunk count');
    // Streaming: publish a file clip before its chunks, so other devices can start
    // downloading while it uploads. PATCH { done: true } finishes it.
    const streaming = body.streaming === true && chunks > 0;
    // A direct file announces itself so it (and only it) may later be relayed through the server.
    const offered = body.offered === true && chunks === 0;

    const maxTtl = ttlDays(this.env) * 86400;
    let ttl = body.ttl === undefined ? maxTtl : Number(body.ttl);
    if (!Number.isFinite(ttl)) return err(400, 'bad ttl');
    ttl = Math.min(maxTtl, Math.max(minTtlSeconds(this.env), Math.floor(ttl)));

    const rev = this.rev + 1;
    const out = this.ctx.storage.transactionSync(() => {
      if (this.sql.exec('SELECT 1 FROM clips WHERE id = ?', id).toArray().length) return { fail: err(409, 'clip already exists') };
      let blob = 0;
      if (streaming) {
        blob = chunks * LIMITS.maxChunkBody; // reserve the most it can grow to until it finishes
      } else if (chunks > 0) {
        const s = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS bytes FROM chunks WHERE clip = ? AND idx < ?', id, chunks).one();
        if (s.n !== chunks) return { fail: err(409, 'upload incomplete', 'incomplete') };
        blob = s.bytes;
      }
      this.sql.exec('DELETE FROM chunks WHERE clip = ? AND idx >= ?', id, chunks);

      // Strictly increasing so every device sorts clips identically.
      const newest = this.sql.exec('SELECT MAX(created) AS t FROM clips').one().t;
      const created = Math.max(Date.now(), (newest || 0) + 1);
      const expires = created + ttl * 1000;
      this.sql.exec(
        'INSERT INTO clips (id, rev, ct, size, created, expires, pinned, chunks, blob, uploading, offered) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)',
        id, rev, ct, ct.length, created, expires, chunks, blob, streaming ? 1 : 0, offered ? 1 : 0
      );
      this.evict(id);
      this.saveRev(rev);
      return { id, created, expires, rev };
    });
    if (out.fail) return out.fail;

    this.rev = rev;
    await this.scheduleAlarm();
    this.broadcast();
    return json(out, 201);
  }

  /** Drop the oldest unpinned clips until the vault is back under its count and size caps. */
  evict(keepId) {
    const rows = this.sql.exec('SELECT id, size + blob AS bytes, pinned FROM clips ORDER BY created ASC').toArray();
    let count = rows.length;
    let bytes = rows.reduce((n, r) => n + r.bytes, 0);
    for (const r of rows) {
      if (count <= LIMITS.maxClips && bytes <= LIMITS.maxVaultBytes) break;
      if (r.pinned || r.id === keepId) continue;
      this.drop(r.id);
      count--;
      bytes -= r.bytes;
    }
  }

  drop(id) {
    this.sql.exec('DELETE FROM chunks WHERE clip = ?', id);
    this.sql.exec('DELETE FROM clips WHERE id = ?', id);
  }

  saveRev(rev) {
    this.sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('rev', ?)", rev);
  }

  async removeClip(id) {
    const rev = this.rev + 1;
    const existed = this.ctx.storage.transactionSync(() => {
      const had = this.sql.exec('SELECT 1 FROM clips WHERE id = ?', id).toArray().length > 0;
      if (had) {
        this.drop(id);
        this.saveRev(rev);
      }
      return had;
    });
    if (existed) {
      this.rev = rev;
      await this.scheduleAlarm();
      this.broadcast();
    }
    return json({ ok: true, rev: this.rev });
  }

  async wipe() {
    const rev = this.rev + 1;
    this.ctx.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM chunks');
      this.sql.exec('DELETE FROM clips');
      this.saveRev(rev);
    });
    this.rev = rev;
    await this.scheduleAlarm();
    this.broadcast();
    return json({ ok: true, rev });
  }

  async patch(request, id) {
    const parsed = await readJson(request, 1024);
    if (parsed.value?.done === true) return this.finish(id);
    if (parsed.value?.want === true) return this.want(id);
    if (Number.isInteger(parsed.value?.relay)) return this.relay(id, parsed.value.relay);
    if (!parsed.value || typeof parsed.value.pinned !== 'boolean') return err(400, 'expected { "pinned": true|false }');
    const pinned = parsed.value.pinned ? 1 : 0;
    const now = Date.now();
    const rev = this.rev + 1;

    const out = this.ctx.storage.transactionSync(() => {
      const row = this.sql.exec(`SELECT pinned, expires FROM clips WHERE id = ? AND ${LIVE}`, id, now).toArray()[0];
      if (!row) return { fail: err(404, 'no such clip') };
      if (row.pinned === pinned) return { same: true, expires: row.expires };
      if (pinned && this.sql.exec('SELECT COUNT(*) AS n FROM clips WHERE pinned = 1').one().n >= LIMITS.maxPinned) {
        return { fail: err(409, `You can pin up to ${LIMITS.maxPinned} clips.`, 'pin_limit') };
      }
      // Unpinning starts a fresh expiry so the clip doesn't vanish on the spot.
      const expires = pinned ? row.expires : now + ttlDays(this.env) * 86400 * 1000;
      this.sql.exec('UPDATE clips SET pinned = ?, expires = ? WHERE id = ?', pinned, expires, id);
      this.saveRev(rev);
      return { expires };
    });
    if (out.fail) return out.fail;
    if (!out.same) {
      this.rev = rev;
      await this.scheduleAlarm();
      this.broadcast();
    }
    return json({ ok: true, rev: this.rev, pinned: !!pinned, expires: out.expires });
  }

  /**
   * A file sent directly between devices exists only on the device that sent it; the
   * server holds just its (encrypted) header. A device that couldn't get it directly
   * flags it, and the sender uploads it the next time it's online.
   */
  async want(id) {
    const rev = this.rev + 1;
    const changed = this.ctx.storage.transactionSync(() => {
      const row = this.sql.exec('SELECT chunks, wanted FROM clips WHERE id = ?', id).toArray()[0];
      if (!row) return null;
      if (row.wanted || row.chunks) return false;
      this.sql.exec('UPDATE clips SET wanted = 1, rev = ? WHERE id = ?', rev, id);
      this.saveRev(rev);
      return true;
    });
    if (changed === null) return err(404, 'no such clip');
    if (changed) {
      this.rev = rev;
      this.broadcast();
    }
    return json({ ok: true, rev: this.rev });
  }

  /** The sender of a direct file uploads it after all: it becomes a streaming upload of `chunks` parts. */
  async relay(id, chunks) {
    if (chunks < 1 || chunks > LIMITS.maxChunks) return err(400, 'bad chunk count');
    const rev = this.rev + 1;
    const out = this.ctx.storage.transactionSync(() => {
      const row = this.sql.exec('SELECT chunks, offered FROM clips WHERE id = ?', id).toArray()[0];
      if (!row) return { fail: err(404, 'no such clip') };
      if (row.chunks) return { same: true };
      if (!row.offered) return { fail: err(409, 'only a direct file can be relayed', 'not_offered') };
      // touched: the upload starts now, however old the clip, so the stalled-upload sweep waits.
      this.sql.exec('UPDATE clips SET chunks = ?, uploading = 1, blob = ?, touched = ?, rev = ? WHERE id = ?',
        chunks, chunks * LIMITS.maxChunkBody, Date.now(), rev, id);
      this.evict(id);
      this.saveRev(rev);
      return {};
    });
    if (out.fail) return out.fail;
    if (!out.same) {
      this.rev = rev;
      await this.scheduleAlarm();
      this.broadcast();
    }
    return json({ ok: true, rev: this.rev });
  }

  /** The last chunk of a streaming upload is in: check it's complete and record its real size. */
  async finish(id) {
    const rev = this.rev + 1;
    const out = this.ctx.storage.transactionSync(() => {
      const row = this.sql.exec('SELECT chunks, uploading FROM clips WHERE id = ?', id).toArray()[0];
      if (!row) return { fail: err(404, 'no such clip') };
      if (!row.uploading) return { same: true };
      const s = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS bytes FROM chunks WHERE clip = ? AND idx < ?', id, row.chunks).one();
      if (s.n !== row.chunks) return { fail: err(409, 'upload incomplete', 'incomplete') };
      this.sql.exec('UPDATE clips SET uploading = 0, blob = ?, rev = ? WHERE id = ?', s.bytes, rev, id);
      this.saveRev(rev);
      return {};
    });
    if (out.fail) return out.fail;
    if (!out.same) {
      this.rev = rev;
      await this.scheduleAlarm();
      this.broadcast();
    }
    return json({ ok: true, rev: this.rev });
  }

  // File chunks

  async putChunk(request, clip, idx) {
    const body = await readBody(request, LIMITS.maxChunkBody);
    if (body === null) return err(413, 'chunk too large');
    if (body.byteLength < 28) return err(400, 'chunk too small'); // IV + GCM tag at the very least
    const now = Date.now();

    let have = 0;
    const fail = this.ctx.storage.transactionSync(() => {
      const owner = this.sql.exec('SELECT chunks, uploading FROM clips WHERE id = ?', clip).toArray()[0];
      if (owner) {
        if (!owner.uploading) return err(409, 'clip already finalised');
        if (idx >= owner.chunks) return err(400, 'chunk index out of range');
        const buf = body.buffer.byteLength === body.byteLength ? body.buffer : body.slice().buffer;
        this.sql.exec('INSERT OR REPLACE INTO chunks (clip, idx, size, created, data) VALUES (?, ?, ?, ?, ?)', clip, idx, body.byteLength, now, buf);
        have = this.sql.exec('SELECT COUNT(*) AS n FROM chunks WHERE clip = ?', clip).one().n;
        return null;
      }
      let pending = this.pendingBytes();
      if (pending + body.byteLength > LIMITS.maxPendingBytes) {
        this.dropStaleUploads(now - 10 * 60 * 1000); // under pressure, give up on uploads idle for 10 minutes
        pending = this.pendingBytes();
        if (pending + body.byteLength > LIMITS.maxPendingBytes) return err(429, 'Too many uploads in progress. Try again in a few minutes.', 'busy');
      }
      const buf = body.buffer.byteLength === body.byteLength ? body.buffer : body.slice().buffer;
      this.sql.exec('INSERT OR REPLACE INTO chunks (clip, idx, size, created, data) VALUES (?, ?, ?, ?, ?)', clip, idx, body.byteLength, now, buf);
      return null;
    });
    if (fail) return fail;
    // Devices downloading this file while it uploads wait for exactly this.
    if (have) this.send({ up: clip, have });

    const due = now + LIMITS.orphanMs + 1000;
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null || alarm > due) await this.ctx.storage.setAlarm(due);
    return json({ ok: true });
  }

  pendingBytes() {
    return this.sql.exec(`SELECT COALESCE(SUM(size), 0) AS bytes FROM chunks WHERE ${UNCLAIMED}`).one().bytes;
  }

  dropStaleUploads(before) {
    this.sql.exec(
      `DELETE FROM chunks WHERE clip IN (SELECT clip FROM chunks WHERE ${UNCLAIMED} GROUP BY clip HAVING MAX(created) < ?)`,
      before
    );
  }

  getChunk(clip, idx) {
    const row = this.sql
      .exec(`SELECT c.data FROM chunks c JOIN clips p ON p.id = c.clip WHERE c.clip = ? AND c.idx = ? AND (p.pinned = 1 OR p.expires > ?)`, clip, idx, Date.now())
      .toArray()[0];
    if (!row) {
      const owner = this.sql.exec(`SELECT uploading FROM clips WHERE id = ? AND ${LIVE}`, clip, Date.now()).toArray()[0];
      if (owner?.uploading) return err(425, 'this part is still uploading', 'not_yet');
      return err(404, 'no such chunk');
    }
    return new Response(row.data, { headers: { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' } });
  }

  /** Which chunks of an upload the server already has, so an interrupted upload or download can resume. */
  storedChunks(clip) {
    const have = this.sql.exec('SELECT idx FROM chunks WHERE clip = ? ORDER BY idx', clip).toArray().map((r) => r.idx);
    return json({ have });
  }

  /** A device gave up on an upload: free its chunks right away. Finalised clips are untouched. */
  abortUpload(clip) {
    this.sql.exec(`DELETE FROM chunks WHERE clip = ? AND ${UNCLAIMED}`, clip);
    return json({ ok: true });
  }

  // Expiry

  async scheduleAlarm() {
    const expiry = this.sql.exec('SELECT MIN(expires) AS t FROM clips WHERE pinned = 0').one().t;
    const idle = this.sql.exec(`SELECT MIN(m) AS t FROM (SELECT MAX(created) AS m FROM chunks WHERE ${UNCLAIMED} GROUP BY clip)`).one().t;
    const stalled = this.sql.exec(`SELECT MIN(${LAST_ACTIVITY}) AS t FROM clips WHERE ${STREAMING}`).one().t;
    const times = [];
    if (expiry != null) times.push(expiry);
    if (idle != null) times.push(idle + LIMITS.orphanMs);
    if (stalled != null) times.push(stalled + LIMITS.orphanMs);
    if (!times.length) return this.ctx.storage.deleteAlarm();
    return this.ctx.storage.setAlarm(Math.max(Math.min(...times) + 250, Date.now() + 1000));
  }

  async alarm() {
    if (!this.exists()) return;
    const now = Date.now();
    const rev = this.rev + 1;
    const expired = this.ctx.storage.transactionSync(() => {
      // Expired clips, and streaming uploads nobody has added to for an hour.
      const dead = this.sql.exec(
        `SELECT id FROM clips WHERE (pinned = 0 AND expires <= ?) OR (${STREAMING} AND ${LAST_ACTIVITY} < ?)`,
        now, now - LIMITS.orphanMs).toArray();
      for (const r of dead) this.drop(r.id);
      this.dropStaleUploads(now - LIMITS.orphanMs);
      if (dead.length) this.saveRev(rev);
      return dead.length;
    });
    if (expired) {
      this.rev = rev;
      this.broadcast(); // devices drop expired clips straight away
    }
    await this.scheduleAlarm();
  }

  // Live updates

  connect(request) {
    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return err(426, 'expected a WebSocket upgrade');
    if (this.ctx.getWebSockets().length >= LIMITS.maxSockets) return err(429, 'too many connected devices', 'busy');
    const pair = new WebSocketPair();
    // Each connection gets a random id for this session only, so devices online at the
    // same time can find each other for direct transfers. It says nothing about the device.
    const peer = crypto.randomUUID();
    const others = this.ctx.getWebSockets().map(peerOf).filter(Boolean);
    this.ctx.acceptWebSocket(pair[1]);
    pair[1].serializeAttachment({ peer });
    pair[1].send(JSON.stringify({ rev: this.rev, peer, peers: others }));
    this.send({ joined: peer }, pair[1]);
    // The client offered ['twinpaste', <secret>]; a browser requires one of them echoed back.
    return new Response(null, { status: 101, webSocket: pair[0], headers: { 'Sec-WebSocket-Protocol': 'twinpaste' } });
  }

  /** No clip data travels over the socket, only the new rev. Devices then sync over HTTP. */
  broadcast() {
    this.send({ rev: this.rev });
  }

  /** Upload progress also travels as `{ up: clipId, have: chunksStored }`, without a rev bump. */
  send(message, except = null) {
    const msg = JSON.stringify(message);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === except) continue;
      try { ws.send(msg); } catch { /* socket is closing */ }
    }
  }

  /**
   * Relay for setting up direct transfers: `{ to, sig }` goes to one connection (or to
   * every other one with to: '*') as `{ from, sig }`. `sig` is sealed with the vault key;
   * the server only passes it on. ('ping' is answered by the runtime, not here.)
   */
  webSocketMessage(ws, data) {
    if (typeof data !== 'string' || data.length > LIMITS.maxSignalChars) return;
    const from = peerOf(ws);
    if (!from || this.flooding(from)) return;
    let msg;
    try { msg = JSON.parse(data); } catch { return; }
    if (!from || typeof msg?.sig !== 'string' || typeof msg.to !== 'string') return;
    const out = JSON.stringify({ from, to: msg.to, sig: msg.sig });
    for (const other of this.ctx.getWebSockets()) {
      if (other === ws || (msg.to !== '*' && peerOf(other) !== msg.to)) continue;
      try { other.send(out); } catch { /* closing */ }
    }
  }

  /** At most 300 relayed messages per connection per 10 seconds (a big catch-up is ~100). */
  flooding(peer) {
    const now = Date.now();
    this.relayed ??= new Map();
    let b = this.relayed.get(peer);
    if (!b || now - b.start > 10_000) {
      b = { start: now, n: 0 };
      this.relayed.set(peer, b);
      if (this.relayed.size > 64) for (const [p, x] of this.relayed) if (now - x.start > 10_000) this.relayed.delete(p);
    }
    return ++b.n > 300;
  }

  webSocketClose(ws) {
    const peer = peerOf(ws);
    try { ws.close(1000, 'bye'); } catch { /* already closed */ }
    if (peer) this.send({ left: peer }, ws);
  }

  webSocketError(ws) {
    try { ws.close(1011, 'error'); } catch { /* already closed */ }
  }
}

function peerOf(ws) {
  try { return ws.deserializeAttachment()?.peer || null; } catch { return null; }
}

function noVault() {
  return err(404, 'No vault with this key exists on this server.', 'no_vault');
}
