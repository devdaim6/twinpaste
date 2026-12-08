// Transfers that outlive the page: an upload's file, kept until the upload finishes,
// and the encrypted chunks a download has fetched so far. Both live in IndexedDB, so
// a reload, a crash or a closed tab picks up where it stopped instead of starting over.
//
// Download chunks are stored still encrypted. If IndexedDB isn't available (some
// private modes), everything here quietly does nothing and transfers just restart.

const NAME = 'twinpaste-transfers';
let opening = null;

function db() {
  if (!opening) {
    opening = new Promise((resolve, reject) => {
      const req = indexedDB.open(NAME, 3);
      req.onupgradeneeded = (e) => {
        if (e.oldVersion < 1) {
          req.result.createObjectStore('uploads', { keyPath: 'id' });
          req.result.createObjectStore('chunks');
        }
        if (e.oldVersion < 2) req.result.createObjectStore('held', { keyPath: 'id' });
        if (e.oldVersion < 3) {
          req.result.createObjectStore('local', { keyPath: 'id' });
          req.result.createObjectStore('gone', { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  return opening;
}

async function run(store, mode, fn) {
  try {
    const d = await db();
    return await new Promise((resolve, reject) => {
      const tx = d.transaction(store, mode);
      const req = fn(tx.objectStore(store));
      tx.oncomplete = () => resolve(req?.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } catch {
    return undefined;
  }
}

const range = (id) => IDBKeyRange.bound(`${id}/`, `${id}/￿`);

/** Unfinished uploads: { id, blob, name, mime, once, thumb, at }. */
export const pendingUploads = {
  put: (u) => run('uploads', 'readwrite', (s) => s.put(u)),
  remove: (id) => run('uploads', 'readwrite', (s) => s.delete(id)),
  all: async () => (await run('uploads', 'readonly', (s) => s.getAll())) || [],
};

/**
 * Files this device sent directly, kept until the clip is gone or has been uploaded:
 * { id, blob, name, mime, chunks, thumb, at }. Only this device has them.
 */
export const heldFiles = {
  put: (f) => run('held', 'readwrite', (s) => s.put(f)),
  remove: (id) => run('held', 'readwrite', (s) => s.delete(id)),
  all: async () => (await run('held', 'readonly', (s) => s.getAll())) || [],
};

/**
 * Clips that travel only between devices (never stored on the server). Every device
 * keeps its own copy, sealed with the vault key: { id, ct, created, expires, pinned, pinAt }.
 */
export const localClips = {
  put: (c) => run('local', 'readwrite', (s) => s.put(c)),
  remove: (id) => run('local', 'readwrite', (s) => s.delete(id)),
  all: async () => (await run('local', 'readonly', (s) => s.getAll())) || [],
};

/** Ids of deleted local clips, so a device that missed the delete can't bring them back: { id, until }. */
export const tombstones = {
  put: (t) => run('gone', 'readwrite', (s) => s.put(t)),
  remove: (id) => run('gone', 'readwrite', (s) => s.delete(id)),
  all: async () => (await run('gone', 'readonly', (s) => s.getAll())) || [],
};

/** Where a download keeps its encrypted chunks: the `store` VaultClient.download takes. */
export function chunkStore(id) {
  return {
    get: (i) => run('chunks', 'readonly', (s) => s.get(`${id}/${i}`)),
    put: (i, sealed) => run('chunks', 'readwrite', (s) => s.put(sealed, `${id}/${i}`)),
  };
}

export const forgetChunks = (id) => run('chunks', 'readwrite', (s) => s.delete(range(id)));

/** Drop saved chunks of clips that no longer exist. */
export async function keepChunksFor(ids) {
  const keys = (await run('chunks', 'readonly', (s) => s.getAllKeys())) || [];
  const gone = new Set(keys.map((k) => String(k).split('/')[0]).filter((id) => !ids.has(id)));
  for (const id of gone) await forgetChunks(id);
}

export async function clearTransfers() {
  await run('local', 'readwrite', (s) => s.clear());
  await run('gone', 'readwrite', (s) => s.clear());
  await run('held', 'readwrite', (s) => s.clear());
  await run('uploads', 'readwrite', (s) => s.clear());
  await run('chunks', 'readwrite', (s) => s.clear());
}
