// Twinpaste in the system tray.
//
// It wraps your own Twinpaste web app (the one your server hosts) in a hidden window,
// so pairing, history, encryption and device-to-device transfer are the same code as
// everywhere else. On top of that it adds what a web page can't do: it watches the
// clipboard and sends what you copy, puts clips from your other devices on the
// clipboard, and adds global shortcuts, notifications and start at login.
//
// Copies that a password manager marks as secret are never sent automatically.
'use strict';

const {
  app, BrowserWindow, Tray, Menu, clipboard, globalShortcut, Notification, nativeImage, shell, session, ipcMain,
} = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

// Test mode (npm test): a pretend clipboard, no tray or shortcuts, events on stdout.
const TEST = process.env.TWINPASTE_TEST === '1';

// On a Linux Wayland desktop an app in the background can't read the clipboard, so
// watching it needs XWayland (as clipboard managers like CopyQ do). Electron picks its
// display backend before this code runs, so restart once with the X11 backend.
const onWayland = process.platform === 'linux' && (process.env.XDG_SESSION_TYPE === 'wayland' || !!process.env.WAYLAND_DISPLAY);
const RELAUNCH = !TEST && onWayland && !process.argv.some((a) => a.startsWith('--ozone-platform'));
if (RELAUNCH) {
  // An AppImage's files vanish when this process exits, so restart through the AppImage itself.
  app.relaunch({ execPath: process.env.APPIMAGE || process.execPath, args: [...process.argv.slice(1), '--ozone-platform=x11'] });
  app.exit(0);
}

if (process.env.TWINPASTE_USER_DATA) app.setPath('userData', process.env.TWINPASTE_USER_DATA);
if (!RELAUNCH && !app.requestSingleInstanceLock()) app.quit();

const PARTITION = 'persist:twinpaste';
const POLL_MS = 600;
const MAX_TEXT = 900_000;
const SHORTCUT_SEND = 'CommandOrControl+Alt+C';
const SHORTCUT_LATEST = 'CommandOrControl+Alt+V';

// Settings

const DEFAULTS = { url: '', autoSend: true, autoCopy: true, notify: true };
const configFile = () => path.join(app.getPath('userData'), 'config.json');
let cfg = loadConfig();

function loadConfig() {
  try {
    return { ...DEFAULTS, ...JSON.parse(fs.readFileSync(configFile(), 'utf8')) };
  } catch {
    return { ...DEFAULTS };
  }
}

function saveConfig() {
  fs.mkdirSync(app.getPath('userData'), { recursive: true });
  fs.writeFileSync(configFile(), JSON.stringify(cfg, null, 2), { mode: 0o600 });
}

/** https, or http on this machine (for development). */
function serverUrl(input) {
  try {
    const u = new URL(String(input).trim());
    const local = u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname);
    return u.protocol === 'https:' || local ? u : null;
  } catch {
    return null;
  }
}

// Clipboard (or the pretend one in tests)
//
// Electron's clipboard calls return promises, and on Linux some of them (listing all
// formats, reading raw buffers) can block forever, so this only ever uses readText,
// writeText and has, each with a time limit.

const fake = { text: '', formats: ['text/plain'] };
const limit = (p, fallback, ms = 2000) => Promise.race([Promise.resolve(p).catch(() => fallback), new Promise((r) => setTimeout(() => r(fallback), ms))]);
// TWINPASTE_REAL_CLIPBOARD=1 keeps test mode but uses the real clipboard (it overwrites it).
const board = TEST && process.env.TWINPASTE_REAL_CLIPBOARD !== '1'
  ? {
      readText: async () => fake.text,
      writeText: async (t) => { fake.text = t; fake.formats = ['text/plain']; },
      has: async (f) => fake.formats.includes(f),
    }
  : {
      readText: async () => String((await limit(clipboard.readText(), '')) ?? ''),
      writeText: (t) => limit(clipboard.writeText(t), undefined),
      has: async (f) => (await limit(clipboard.has(f), false)) === true,
    };

/**
 * Password managers flag what they copy so clipboard tools leave it alone: KDE and
 * KeePassXC on Linux, the nspasteboard convention on macOS, and the Windows format
 * that tells clipboard monitors to skip it (KeePass, 1Password, Bitwarden use it).
 */
const SECRET_FORMATS = [
  'x-kde-passwordManagerHint',
  'org.nspasteboard.ConcealedType',
  'org.nspasteboard.TransientType',
  'ExcludeClipboardContentFromMonitorProcessing',
];

async function isSecret() {
  for (const f of SECRET_FORMATS) if (await board.has(f)) return true;
  return false;
}

// Windows

let win = null;
let setupWin = null;
let tray = null;
let quitting = false;
let ready = false; // the web app is connected and can send

function emit(event) {
  if (TEST) process.stdout.write(JSON.stringify(event) + '\n');
}

function sameOrigin(url) {
  try {
    return new URL(url).origin === new URL(cfg.url).origin;
  } catch {
    return false;
  }
}

function openApp(link) {
  ready = false;
  joining = !!link && /#k=/.test(link);
  if (!win) {
    win = new BrowserWindow({
      width: 480,
      height: 780,
      show: false,
      title: 'Twinpaste',
      icon: path.join(__dirname, 'icons', 'icon-512.png'),
      autoHideMenuBar: true,
      webPreferences: {
        preload: path.join(__dirname, 'preload.js'),
        partition: PARTITION,
        contextIsolation: true,
        sandbox: true,
        nodeIntegration: false,
      },
    });
    // Stay on your server; open any other link in the browser.
    win.webContents.on('will-navigate', (e, url) => {
      if (!sameOrigin(url)) {
        e.preventDefault();
        if (/^https?:/.test(url)) shell.openExternal(url);
      }
    });
    win.webContents.setWindowOpenHandler(({ url }) => {
      if (/^https?:/.test(url)) shell.openExternal(url);
      return { action: 'deny' };
    });
    win.on('close', (e) => {
      if (!quitting && !TEST) {
        e.preventDefault();
        win.hide();
      }
    });
    win.webContents.on('did-finish-load', waitUntilConnected);
  }
  win.loadURL(link || cfg.url);
}

let joining = false;

/** The web app is ready once its status dot says it's online. */
async function waitUntilConnected() {
  if (joining) {
    // You pasted a pairing link in setup: open the vault it names, no extra click.
    joining = false;
    await win.webContents.executeJavaScript(
      "(() => { const go = document.getElementById('setup-go'); if (go && !document.getElementById('setup').hidden && document.getElementById('join-key').value) go.click(); })()",
    ).catch(() => {});
  }
  for (let i = 0; i < 120 && win && !win.isDestroyed(); i++) {
    const ok = await win.webContents
      .executeJavaScript("!!window.twinpasteSend && document.querySelector('#status')?.dataset.state === 'ok'")
      .catch(() => false);
    if (ok) {
      ready = true;
      emit({ ready: true });
      return;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
}

function showApp() {
  if (!cfg.url) return showSetup();
  if (!win) openApp();
  win.show();
  win.focus();
}

function showSetup() {
  if (setupWin) return setupWin.focus();
  setupWin = new BrowserWindow({
    width: 460,
    height: 460,
    resizable: false,
    title: 'Set up Twinpaste',
    icon: path.join(__dirname, 'icons', 'icon-512.png'),
    autoHideMenuBar: true,
    webPreferences: { preload: path.join(__dirname, 'setup-preload.js'), contextIsolation: true, sandbox: true },
  });
  setupWin.loadFile(path.join(__dirname, 'setup.html'));
  setupWin.on('closed', () => { setupWin = null; });
}

ipcMain.handle('setup-url', (e, input) => {
  if (!setupWin || e.sender !== setupWin.webContents) return 'Unexpected request.';
  const u = serverUrl(input);
  if (!u) return 'Enter your Twinpaste address, starting with https://';
  // Remember only the server. A pairing link's key stays in the app's own storage.
  cfg.url = `${u.origin}/`;
  saveConfig();
  openApp(u.href);
  setupWin.close();
  win.show();
  buildTray();
  return '';
});

// Clipboard: send what you copy, receive what others send

let lastSeen = '';
let lastWritten = null;

async function watchClipboard() {
  lastSeen = await board.readText(); // don't send whatever was copied before Twinpaste started
  let busy = false;
  setInterval(async () => {
    if (busy) return; // one check at a time, however slow the clipboard is
    busy = true;
    try {
      const text = await board.readText();
      if (text === lastSeen) return;
      lastSeen = text;
      if (text === lastWritten) return; // we put it there
      if (!cfg.autoSend || !text.trim()) return;
      if (await isSecret()) return emit({ skipped: 'secret' });
      await send(text);
    } catch (e) {
      console.error('clipboard check failed:', e?.message || e);
    } finally {
      busy = false;
    }
  }, POLL_MS);
}

async function send(text) {
  if (!ready || !win) return false;
  if (text.length > MAX_TEXT) return notify('Not sent', 'That copy is too long to send as a clip.');
  const ok = await win.webContents.executeJavaScript(`window.twinpasteSend(${JSON.stringify(text)})`).catch(() => false);
  if (ok) emit({ sent: text });
  return ok;
}

ipcMain.on('incoming', (e, clip) => {
  if (!win || e.sender !== win.webContents || !clip || typeof clip.text !== 'string') return;
  const from = clip.from || 'another device';
  if (cfg.autoCopy && !clip.once) {
    lastWritten = clip.text;
    lastSeen = clip.text;
    board.writeText(clip.text).then(() => emit({ clipboard: clip.text }));
  }
  if (cfg.notify) {
    if (clip.once) notify(`One-time clip from ${from}`, 'Open Twinpaste to reveal it.');
    else notify(`From ${from}`, `${preview(clip.text)}${cfg.autoCopy ? '\nCopied: ready to paste.' : ''}`);
  }
});

async function copyLatest() {
  if (!win) return;
  const latest = await win.webContents.executeJavaScript('window.twinpasteLatest && window.twinpasteLatest()').catch(() => null);
  if (!latest) return notify('Twinpaste', 'No text clips yet.');
  lastWritten = latest.text;
  lastSeen = latest.text;
  await board.writeText(latest.text);
  emit({ clipboard: latest.text });
  notify('Latest clip copied', preview(latest.text));
}

async function sendNow() {
  const text = await board.readText();
  if (!text.trim()) return notify('Twinpaste', 'The clipboard is empty.');
  // A deliberate shortcut press sends even a password-manager copy: you asked for it.
  if (await send(text)) notify('Sent', preview(text));
  else notify('Not sent', 'Twinpaste isn\'t connected yet.');
}

const preview = (t) => (t.replace(/\s+/g, ' ').trim().slice(0, 120) || '(blank)');

function notify(title, body) {
  emit({ notify: { title, body } });
  if (TEST || !Notification.isSupported()) return;
  const n = new Notification({ title, body, silent: true, icon: path.join(__dirname, 'icons', 'icon-192.png') });
  n.on('click', showApp);
  n.show();
}

// Start at login

function linuxAutostart() {
  return path.join(os.homedir(), '.config', 'autostart', 'twinpaste.desktop');
}

function startsAtLogin() {
  if (process.platform === 'linux') return fs.existsSync(linuxAutostart());
  return app.getLoginItemSettings().openAtLogin;
}

function setStartAtLogin(on) {
  if (process.platform !== 'linux') return app.setLoginItemSettings({ openAtLogin: on, openAsHidden: true });
  const file = linuxAutostart();
  if (!on) return fs.rmSync(file, { force: true });
  const exec = process.env.APPIMAGE || process.execPath;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `[Desktop Entry]\nType=Application\nName=Twinpaste\nExec="${exec}" --hidden\nX-GNOME-Autostart-enabled=true\n`);
}

// Tray

function buildTray() {
  if (TEST) return;
  if (!tray) {
    const icon = nativeImage.createFromPath(path.join(__dirname, 'icons', 'icon-192.png')).resize({ width: 22, height: 22 });
    tray = new Tray(icon);
    tray.setToolTip('Twinpaste');
    tray.on('click', showApp);
  }
  const toggle = (key) => () => { cfg[key] = !cfg[key]; saveConfig(); buildTray(); };
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open Twinpaste', click: showApp },
    { type: 'separator' },
    { label: 'Send clipboard now', accelerator: SHORTCUT_SEND, click: sendNow, enabled: !!cfg.url },
    { label: 'Copy latest clip', accelerator: SHORTCUT_LATEST, click: copyLatest, enabled: !!cfg.url },
    { type: 'separator' },
    { label: 'Send what I copy', type: 'checkbox', checked: cfg.autoSend, click: toggle('autoSend') },
    { label: 'Put received clips on my clipboard', type: 'checkbox', checked: cfg.autoCopy, click: toggle('autoCopy') },
    { label: 'Show notifications', type: 'checkbox', checked: cfg.notify, click: toggle('notify') },
    { label: 'Start at login', type: 'checkbox', checked: startsAtLogin(), click: (item) => setStartAtLogin(item.checked) },
    { type: 'separator' },
    { label: 'Change server…', click: () => { cfg.url = ''; saveConfig(); win?.destroy(); win = null; ready = false; showSetup(); buildTray(); } },
    { label: 'Quit Twinpaste', click: () => { quitting = true; app.quit(); } },
  ]));
}

// Tests drive the pretend clipboard through stdin.
function testCommands() {
  let buf = '';
  process.stdin.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      try {
        const m = JSON.parse(line);
        if (typeof m.copy === 'string') { fake.text = m.copy; fake.formats = ['text/plain']; }
        if (typeof m.copySecret === 'string') { fake.text = m.copySecret; fake.formats = ['text/plain', 'x-kde-passwordManagerHint']; }
        if (m.latest) copyLatest();
        if (m.sendNow) sendNow();
        if (m.quit) { quitting = true; app.quit(); }
      } catch { /* ignore */ }
    }
  });
}

// Start

app.on('second-instance', showApp);
app.on('window-all-closed', () => { if (TEST) app.quit(); }); // the tray keeps it running otherwise
app.on('before-quit', () => { quitting = true; });
app.on('will-quit', () => globalShortcut.unregisterAll());

if (!RELAUNCH) app.whenReady().then(() => {
  // Only your server's page may use the camera (QR pairing) and notifications.
  session.fromPartition(PARTITION).setPermissionRequestHandler((wc, permission, callback, details) => {
    callback(['media', 'notifications', 'clipboard-sanitized-write'].includes(permission) && sameOrigin(details.requestingUrl || wc.getURL()));
  });
  if (process.platform === 'darwin') app.dock?.hide();
  if (TEST) {
    if (process.env.TWINPASTE_LINK) {
      const u = serverUrl(process.env.TWINPASTE_LINK);
      cfg.url = `${u.origin}/`;
      openApp(u.href);
    }
    testCommands();
  } else {
    buildTray();
    globalShortcut.register(SHORTCUT_SEND, sendNow);
    globalShortcut.register(SHORTCUT_LATEST, copyLatest);
    if (cfg.url) {
      openApp();
      if (!process.argv.includes('--hidden')) win.show();
    } else {
      showSetup();
    }
  }
  watchClipboard();
});
