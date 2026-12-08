// Registry: a single Durable Object for the whole server. It knows which vaults
// exist (so the server stays private: by default the first vault claims it) and
// it relays the short-lived, end-to-end encrypted "link a device" messages.
import { DurableObject } from 'cloudflare:workers';
import { LIMITS, json, err, publicLimits } from './util.js';

export class Registry extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS vaults (id TEXT PRIMARY KEY, created INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL)');
  }

  maxVaults() {
    const n = Number(this.env.MAX_VAULTS);
    return Number.isInteger(n) && n > 0 ? n : 1;
  }

  count() {
    return this.sql.exec('SELECT COUNT(*) AS n FROM vaults').one().n;
  }

  has(id) {
    return this.sql.exec('SELECT 1 FROM vaults WHERE id = ?', id).toArray().length > 0;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/info') {
      const n = this.count();
      return json({ ok: true, version: 2, claimed: n > 0, canCreate: n < this.maxVaults(), limits: publicLimits(this.env) });
    }

    if (path === '/claim' && request.method === 'POST') {
      const { id } = await request.json();
      if (this.has(id)) return json({ ok: true });
      if (this.count() >= this.maxVaults()) return err(403, 'server is full', 'server_full');
      this.sql.exec('INSERT INTO vaults (id, created) VALUES (?, ?)', id, Date.now());
      return json({ ok: true });
    }

    if (path === '/release' && request.method === 'POST') {
      const { id } = await request.json();
      this.sql.exec('DELETE FROM vaults WHERE id = ?', id);
      return json({ ok: true });
    }

    const link = /^\/link\/([A-Za-z0-9_-]{16,64})$/.exec(path);
    if (link) {
      const now = Date.now();
      this.sql.exec('DELETE FROM links WHERE expires <= ?', now);

      if (request.method === 'POST') {
        // Only a device that is already in a vault on this server may answer a link request.
        if (!this.has(request.headers.get('X-Vault-Id') || '')) return err(404, 'unknown vault', 'no_vault');
        const data = await request.text();
        if (!data || data.length > LIMITS.maxLinkBody) return err(413, 'link message too large');
        if (this.sql.exec('SELECT COUNT(*) AS n FROM links').one().n >= LIMITS.maxLinks) return err(429, 'too many pending links', 'busy');
        // First answer wins. Nobody can replace a message that is already waiting.
        const added = this.sql.exec('INSERT INTO links (id, data, expires) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING RETURNING id',
          link[1], data, now + LIMITS.linkTtlMs).toArray().length;
        if (!added) return err(409, 'this device was already answered', 'link_taken');
        return json({ ok: true });
      }

      if (request.method === 'GET') {
        // One-shot: the waiting device takes the message and it is gone.
        const row = this.sql.exec('DELETE FROM links WHERE id = ? RETURNING data', link[1]).toArray()[0];
        if (!row) return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } });
        return new Response(row.data, { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
      }
    }

    return err(404, 'not found');
  }
}
