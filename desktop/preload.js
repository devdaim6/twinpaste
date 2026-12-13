// The only thing the web app can reach from the desktop shell: "a clip arrived".
// Everything else (clipboard, tray, shortcuts) stays in the main process.
'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('TwinpasteDesktop', {
  incoming(clip) {
    ipcRenderer.send('incoming', {
      id: String(clip?.id || ''),
      text: String(clip?.text || '').slice(0, 1_000_000),
      from: String(clip?.from || '').slice(0, 60),
      once: !!clip?.once,
    });
  },
});
