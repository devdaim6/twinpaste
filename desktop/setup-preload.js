'use strict';
const { contextBridge, ipcRenderer } = require('electron');

// Resolves to '' on success, or an error message to show.
contextBridge.exposeInMainWorld('setup', { submit: (url) => ipcRenderer.invoke('setup-url', String(url || '')) });
