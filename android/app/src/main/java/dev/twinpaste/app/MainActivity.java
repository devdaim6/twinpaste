package dev.twinpaste.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.util.Base64;
import android.view.WindowInsets;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Locale;

/**
 * A thin native shell around the Twinpaste web UI.
 *
 * The web app (bundled from ../../web) is served from https://appassets.androidplatform.net,
 * which is a secure context, so WebCrypto works exactly like in a browser. All encryption
 * happens in that JavaScript; this class only adds what a browser can't do well on Android:
 * system clipboard, "Share to Twinpaste", saving to Downloads, file picking and the camera for QR.
 */
public class MainActivity extends Activity {
    private static final String HOST = "appassets.androidplatform.net";
    private static final String START_URL = "https://" + HOST + "/index.html";
    private static final int REQ_FILE = 1;
    private static final int REQ_CAMERA = 2;
    private static final int MAX_SHARE_BYTES = 25 * 1024 * 1024 + 1; // JS rejects anything bigger with a friendly message
    static final String ACTION_SEND_CLIPBOARD = "dev.twinpaste.app.SEND_CLIPBOARD";
    static final String ACTION_COPY_LATEST = "dev.twinpaste.app.COPY_LATEST";
    /** The non-exported alias the shortcuts and tile use. Only it may trigger those two actions. */
    static final String SHORTCUT_ALIAS = "dev.twinpaste.app.ShortcutAction";

    private WebView web;
    private ValueCallback<Uri[]> fileCallback;
    private PermissionRequest pendingPermission;
    private JSONArray pendingShares = new JSONArray(); // handed to JS via takeShare()
    private String pendingAction; // handed to JS via takeAction()

    @Override
    @SuppressLint("SetJavaScriptEnabled") // the page is our own bundled code; external links open in the browser
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        web = new WebView(this);
        setContentView(web);
        applyInsets();

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setMediaPlaybackRequiresUserGesture(false); // camera preview for QR scanning

        bridge = new Bridge();
        web.addJavascriptInterface(bridge, "AndroidBridge");
        web.setWebViewClient(new LocalAssetsClient());
        web.setWebChromeClient(new Chrome());
        web.loadUrl(START_URL);

        handleIntent(getIntent());
    }

    /** Keep the page clear of the status bar, navigation bar and keyboard (edge-to-edge on Android 15+). */
    @SuppressWarnings("deprecation")
    private void applyInsets() {
        web.setOnApplyWindowInsetsListener((v, insets) -> {
            int l, t, r, b;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                android.graphics.Insets ime = insets.getInsets(WindowInsets.Type.ime());
                l = bars.left; t = bars.top; r = bars.right; b = Math.max(bars.bottom, ime.bottom);
            } else {
                l = insets.getSystemWindowInsetLeft(); t = insets.getSystemWindowInsetTop();
                r = insets.getSystemWindowInsetRight(); b = insets.getSystemWindowInsetBottom();
            }
            v.setPadding(l, t, r, b);
            return insets;
        });
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    // Share sheet: "Share → Twinpaste"

    @SuppressWarnings("deprecation")
    private static Uri streamExtra(Intent intent) {
        if (Build.VERSION.SDK_INT >= 33) return intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri.class);
        return intent.getParcelableExtra(Intent.EXTRA_STREAM);
    }

    @SuppressWarnings("deprecation")
    private static ArrayList<Uri> streamsExtra(Intent intent) {
        if (Build.VERSION.SDK_INT >= 33) return intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri.class);
        return intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
    }

    /**
     * Turns whatever another app handed us into JSON for the page:
     * "Share → Twinpaste" (one or many items), "Twinpaste" in the text-selection menu,
     * and the "Send clipboard" / "Copy latest" shortcuts and Quick Settings tile.
     */
    private void handleIntent(Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        String action = intent.getAction();
        try {
            JSONArray items = new JSONArray();
            if (Intent.ACTION_SEND.equals(action)) {
                Uri stream = streamExtra(intent);
                CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
                if (stream != null) items.put(fileItem(stream, intent.getType()));
                else if (text != null) items.put(textItem(text));
            } else if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                ArrayList<Uri> streams = streamsExtra(intent);
                if (streams != null) for (Uri u : streams) items.put(fileItem(u, intent.getType()));
            } else if (Intent.ACTION_PROCESS_TEXT.equals(action)) {
                CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT);
                if (text != null) items.put(textItem(text));
            } else if ((ACTION_SEND_CLIPBOARD.equals(action) || ACTION_COPY_LATEST.equals(action))
                    && intent.getComponent() != null && SHORTCUT_ALIAS.equals(intent.getComponent().getClassName())) {
                synchronized (this) {
                    pendingAction = ACTION_SEND_CLIPBOARD.equals(action) ? "send-clipboard" : "copy-latest";
                }
                web.evaluateJavascript("window.onAndroidAction && window.onAndroidAction()", null);
            }
            if (items.length() > 0) {
                synchronized (this) {
                    for (int i = 0; i < items.length(); i++) pendingShares.put(items.get(i));
                }
                // If the page is already running it picks this up now; otherwise on startup.
                web.evaluateJavascript("window.onAndroidShare && window.onAndroidShare()", null);
            }
        } catch (Exception e) {
            Toast.makeText(this, "Couldn't read the shared item", Toast.LENGTH_SHORT).show();
        }
        intent.setAction(Intent.ACTION_MAIN); // don't replay it on rotation
    }

    private static JSONObject textItem(CharSequence text) throws JSONException {
        return new JSONObject().put("kind", "text").put("text", text.toString());
    }

    private JSONObject fileItem(Uri uri, String fallbackMime) throws JSONException, IOException {
        // Only content:// URIs from a sharing app. A file:// URI could point into our own
        // private storage, and another app must not be able to make us upload that.
        if (!"content".equals(uri.getScheme())) throw new IOException("unsupported URI scheme");
        String mime = getContentResolver().getType(uri);
        return new JSONObject()
                .put("kind", "file")
                .put("name", displayName(uri))
                .put("mime", mime != null ? mime : fallbackMime)
                .put("data", Base64.encodeToString(readUpTo(uri, MAX_SHARE_BYTES), Base64.NO_WRAP));
    }

    private String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) return c.getString(0);
        } catch (Exception ignored) { }
        String last = uri.getLastPathSegment();
        return last != null ? last : "shared-file";
    }

    private byte[] readUpTo(Uri uri, int max) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IOException("no stream");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while (out.size() < max && (n = in.read(buf)) > 0) out.write(buf, 0, Math.min(n, max - out.size()));
            return out.toByteArray();
        }
    }

    // JS bridge (window.AndroidBridge)

    private Bridge bridge;

    @Override
    protected void onDestroy() {
        if (bridge != null) bridge.abandonSaves(); // don't leave half-written, hidden files behind
        super.onDestroy();
    }

    /** A file name for Downloads: no folders, no hidden or "..", nothing empty. */
    static String safeName(String name) {
        String n = name == null ? "" : name.replaceAll("[\\/\\p{Cntrl}]", "_").replaceAll("\\.\\.+", ".").replaceAll("^\\.+", "");
        if (n.length() > 200) n = n.substring(0, 200);
        return n.isEmpty() ? "file" : n;
    }

    private class Bridge {
        @JavascriptInterface
        public boolean copy(String text) {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            cm.setPrimaryClip(ClipData.newPlainText("Twinpaste", text));
            return true;
        }

        /** Works while the app is in the foreground (Android 10+ blocks background clipboard reads). */
        @JavascriptInterface
        public String readClipboard() {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            ClipData clip = cm.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0) return "";
            CharSequence t = clip.getItemAt(0).coerceToText(MainActivity.this);
            return t != null ? t.toString() : "";
        }

        @JavascriptInterface
        public boolean saveFile(String name, String mime, String base64) {
            try {
                ContentValues v = new ContentValues();
                v.put(MediaStore.MediaColumns.DISPLAY_NAME, safeName(name));
                v.put(MediaStore.MediaColumns.MIME_TYPE, mime != null ? mime : "application/octet-stream");
                v.put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/Twinpaste");
                Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                if (uri == null) return false;
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) return false;
                    out.write(Base64.decode(base64, Base64.DEFAULT));
                }
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        // Streaming save, for files too big to hand over in one piece (direct transfers have no size cap).

        private final java.util.Map<Integer, Object[]> saves = new java.util.HashMap<>(); // id -> { Uri, OutputStream }
        private int nextSave = 1;
        private static final int MAX_OPEN_SAVES = 4;

        /** Close and delete every save that never finished. */
        synchronized void abandonSaves() {
            for (Object[] s : saves.values()) {
                try { ((OutputStream) s[1]).close(); } catch (Exception ignored) { /* best effort */ }
                try { getContentResolver().delete((Uri) s[0], null, null); } catch (Exception ignored) { /* best effort */ }
            }
            saves.clear();
        }

        /** Start writing a file to Downloads/Twinpaste. Returns an id for appendSave/finishSave, or 0. */
        @JavascriptInterface
        public synchronized int startSave(String name, String mime) {
            if (saves.size() >= MAX_OPEN_SAVES) return 0;
            Uri uri = null;
            try {
                ContentValues v = new ContentValues();
                v.put(MediaStore.MediaColumns.DISPLAY_NAME, safeName(name));
                v.put(MediaStore.MediaColumns.MIME_TYPE, mime != null ? mime : "application/octet-stream");
                v.put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/Twinpaste");
                v.put(MediaStore.MediaColumns.IS_PENDING, 1); // hidden from other apps until it's complete
                uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                if (uri == null) return 0;
                OutputStream out = getContentResolver().openOutputStream(uri);
                if (out == null) throw new IOException("no output stream");
                int id = nextSave++;
                saves.put(id, new Object[] { uri, out });
                return id;
            } catch (Exception e) {
                // Don't leave an empty, hidden entry in Downloads.
                if (uri != null) try { getContentResolver().delete(uri, null, null); } catch (Exception ignored) { /* best effort */ }
                return 0;
            }
        }

        @JavascriptInterface
        public synchronized boolean appendSave(int id, String base64) {
            Object[] s = saves.get(id);
            if (s == null) return false;
            try {
                ((OutputStream) s[1]).write(Base64.decode(base64, Base64.DEFAULT));
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        /** Close the file. With ok = false (cancelled or failed) the partial file is deleted. */
        @JavascriptInterface
        public synchronized boolean finishSave(int id, boolean ok) {
            Object[] s = saves.remove(id);
            if (s == null) return false;
            Uri uri = (Uri) s[0];
            try {
                ((OutputStream) s[1]).close();
                if (!ok) {
                    getContentResolver().delete(uri, null, null);
                    return true;
                }
                ContentValues v = new ContentValues();
                v.put(MediaStore.MediaColumns.IS_PENDING, 0);
                getContentResolver().update(uri, v, null, null);
                return true;
            } catch (Exception e) {
                try { getContentResolver().delete(uri, null, null); } catch (Exception ignored) { /* best effort */ }
                return false;
            }
        }

        /** JSON array of shared items, or "" when there's nothing new. Each item is handed over once. */
        @JavascriptInterface
        public String takeShare() {
            synchronized (MainActivity.this) {
                if (pendingShares.length() == 0) return "";
                String s = pendingShares.toString();
                pendingShares = new JSONArray();
                return s;
            }
        }

        /** "send-clipboard", "copy-latest", or "" (from a launcher shortcut or the Quick Settings tile). */
        @JavascriptInterface
        public String takeAction() {
            synchronized (MainActivity.this) {
                String a = pendingAction;
                pendingAction = null;
                return a != null ? a : "";
            }
        }

        @JavascriptInterface
        public String deviceName() {
            String model = Build.MODEL;
            String maker = Build.MANUFACTURER;
            if (model == null || model.isEmpty()) return "Android";
            if (maker != null && !maker.isEmpty() && !model.toLowerCase(Locale.ROOT).startsWith(maker.toLowerCase(Locale.ROOT))) {
                model = maker.substring(0, 1).toUpperCase(Locale.ROOT) + maker.substring(1) + " " + model;
            }
            return model;
        }
    }

    // Serve bundled web assets

    private class LocalAssetsClient extends WebViewClient {
        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
            Uri u = req.getUrl();
            if (!HOST.equals(u.getHost())) return null; // API calls go to the real server
            String path = u.getPath() == null ? "" : u.getPath().replaceFirst("^/+", "");
            if (path.isEmpty()) path = "index.html";
            try {
                InputStream in = getAssets().open(path);
                return new WebResourceResponse(mimeFor(path), "utf-8", in);
            } catch (IOException e) {
                return new WebResourceResponse("text/plain", "utf-8", 404, "Not Found",
                        Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
        }

        /** External links (e.g. a clip's "Open" button) go to the browser, never inside the app. */
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
            Uri u = req.getUrl();
            if (HOST.equals(u.getHost())) return false;
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, u));
            } catch (Exception ignored) { }
            return true;
        }
    }

    private static String mimeFor(String path) {
        String p = path.toLowerCase(Locale.ROOT);
        if (p.endsWith(".html")) return "text/html";
        if (p.endsWith(".js") || p.endsWith(".mjs")) return "text/javascript";
        if (p.endsWith(".css")) return "text/css";
        if (p.endsWith(".svg")) return "image/svg+xml";
        if (p.endsWith(".png")) return "image/png";
        if (p.endsWith(".json")) return "application/json";
        if (p.endsWith(".webmanifest")) return "application/manifest+json";
        return "application/octet-stream";
    }

    // File picker + camera permission

    private class Chrome extends WebChromeClient {
        @Override
        public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
            if (fileCallback != null) fileCallback.onReceiveValue(null);
            fileCallback = callback;
            try {
                startActivityForResult(params.createIntent(), REQ_FILE);
            } catch (Exception e) {
                fileCallback = null;
                return false;
            }
            return true;
        }

        @Override
        public void onPermissionRequest(PermissionRequest request) {
            boolean wantsCamera = false;
            for (String r : request.getResources()) if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) wantsCamera = true;
            if (!wantsCamera || !HOST.equals(request.getOrigin().getHost())) {
                request.deny();
                return;
            }
            if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                request.grant(new String[]{PermissionRequest.RESOURCE_VIDEO_CAPTURE});
            } else {
                pendingPermission = request;
                requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] results) {
        super.onRequestPermissionsResult(code, perms, results);
        if (code != REQ_CAMERA || pendingPermission == null) return;
        if (results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            pendingPermission.grant(new String[]{PermissionRequest.RESOURCE_VIDEO_CAPTURE});
        } else {
            pendingPermission.deny();
        }
        pendingPermission = null;
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code == REQ_FILE && fileCallback != null) {
            fileCallback.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(result, data));
            fileCallback = null;
        }
    }

    @Override protected void onResume() { super.onResume(); web.onResume(); }
    @Override protected void onPause() { web.onPause(); super.onPause(); }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack();
        else super.onBackPressed();
    }
}
