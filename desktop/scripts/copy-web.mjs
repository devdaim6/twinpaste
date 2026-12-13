// Copy the web app into desktop/web so electron-builder bundles it: the desktop app
// never loads code from the server.
import { cpSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const from = join(here, '..', '..', 'web');
const to = join(here, '..', 'web');
rmSync(to, { recursive: true, force: true });
// _headers and the service worker only matter on the server.
cpSync(from, to, { recursive: true, filter: (src) => !/[\\/](_headers|sw\.js)$/.test(src) });
console.log('bundled web app ->', to);
