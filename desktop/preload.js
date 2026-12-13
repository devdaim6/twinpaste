// The only things the web app can reach from the desktop shell: which server to use,
// and "a clip arrived". Everything else (clipboard, tray, shortcuts) stays in the main
// process, which only answers our own bundled page (see fromApp in main.js).
'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('TwinpasteDesktop', {
  server: ipcRenderer.sendSync('desktop-server'),
  incoming(clip) {
    ipcRenderer.send('incoming', {
      id: String(clip?.id || ''),
      text: String(clip?.text || '').slice(0, 1_000_000),
      from: String(clip?.from || '').slice(0, 60),
      once: !!clip?.once,
    });
  },
});
