package com.atsp.app;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.ContentValues;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;
import android.window.OnBackInvokedDispatcher;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Hosts the ATSP web UI in a WebView, backed by the Python server that runs
 * inside this process (see src/main/pyshim/android_main.py).
 */
public class MainActivity extends Activity {
    private static final String TAG = "ATSP";
    private static final int REQ_FILE = 42;
    private static volatile int port = 0;

    private WebView web;
    private ValueCallback<Uri[]> fileCallback;
    private String pendingShare;
    private boolean uiLoaded;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        web = new WebView(this);
        setContentView(web);
        configureWebView();
        pendingShare = sharedText(getIntent());

        web.loadDataWithBaseURL(null, splash("Starting analysis engine…"), "text/html", "utf-8", null);
        new Thread(this::bootBackend, "atsp-boot").start();

        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::handleBack);
        }
    }

    private void bootBackend() {
        try {
            if (port == 0) {
                if (!Python.isStarted()) Python.start(new AndroidPlatform(this));
                File staticDir = new File(getFilesDir(), "static");
                copyAssetDir("static", staticDir);
                PyObject main = Python.getInstance().getModule("android_main");
                port = main.callAttr("start", getFilesDir().getAbsolutePath(),
                        staticDir.getAbsolutePath()).toInt();
                Log.i(TAG, "backend ready on port " + port);
            }
            runOnUiThread(() -> {
                uiLoaded = true;
                web.loadUrl(baseUrl() + "/");
            });
        } catch (Throwable t) {
            Log.e(TAG, "backend failed", t);
            String msg = String.valueOf(t.getMessage()).replace("<", "&lt;");
            runOnUiThread(() -> web.loadDataWithBaseURL(null,
                    splash("Failed to start: " + msg), "text/html", "utf-8", null));
        }
    }

    private static String baseUrl() {
        return "http://127.0.0.1:" + port;
    }

    private void configureWebView() {
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setMediaPlaybackRequiresUserGesture(true);
        web.addJavascriptInterface(new Bridge(), "AndroidBridge");

        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                if ("127.0.0.1".equals(u.getHost())) return false;   // our own server
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, u));  // external links → browser
                } catch (Exception ignored) { }
                return true;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                deliverSharedText();
            }
        });

        // A WebChromeClient is required for alert()/prompt() (2FA code, case
        // names) and for <input type="file"> (document + OCR image upload).
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> cb,
                                             FileChooserParams params) {
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = cb;
                try {
                    startActivityForResult(params.createIntent(), REQ_FILE);
                } catch (Exception e) {
                    fileCallback = null;
                    return false;
                }
                return true;
            }
        });

        // Report PDFs (links carry ?token=) are fetched by the system downloader.
        web.setDownloadListener((url, ua, contentDisposition, mime, length) -> {
            try {
                String name = URLUtil.guessFileName(url, contentDisposition, mime);
                DownloadManager.Request r = new DownloadManager.Request(Uri.parse(url))
                        .setMimeType(mime)
                        .setTitle(name)
                        .setNotificationVisibility(
                                DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                        .setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name);
                ((DownloadManager) getSystemService(DOWNLOAD_SERVICE)).enqueue(r);
                Toast.makeText(this, "Downloading " + name, Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, "Download failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        });
    }

    /** JS → Java bridge for things a WebView cannot do itself. */
    private class Bridge {
        @JavascriptInterface
        public void saveText(String name, String text, String mime) {
            String safe = name.replaceAll("[^A-Za-z0-9._-]", "_");
            try {
                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues v = new ContentValues();
                    v.put(MediaStore.Downloads.DISPLAY_NAME, safe);
                    v.put(MediaStore.Downloads.MIME_TYPE, mime);
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                    if (uri == null) throw new IOException("MediaStore insert failed");
                    try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                        out.write(text.getBytes(StandardCharsets.UTF_8));
                    }
                } else {
                    File f = new File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), safe);
                    try (OutputStream out = new FileOutputStream(f)) {
                        out.write(text.getBytes(StandardCharsets.UTF_8));
                    }
                }
                runOnUiThread(() -> Toast.makeText(MainActivity.this,
                        "Saved " + safe + " to Downloads", Toast.LENGTH_SHORT).show());
            } catch (IOException e) {
                runOnUiThread(() -> Toast.makeText(MainActivity.this,
                        "Save failed: " + e.getMessage(), Toast.LENGTH_LONG).show());
            }
        }
    }

    // ── "Share to ATSP" from other apps ──────────────────────────
    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        String t = sharedText(intent);
        if (t != null) {
            pendingShare = t;
            if (uiLoaded) deliverSharedText();
        }
    }

    private static String sharedText(Intent i) {
        if (i != null && Intent.ACTION_SEND.equals(i.getAction())) {
            return i.getStringExtra(Intent.EXTRA_TEXT);
        }
        return null;
    }

    private void deliverSharedText() {
        if (pendingShare == null || !uiLoaded) return;
        String js = "(function(t){if(typeof SESSION==='undefined'||!SESSION)return false;"
                + "navigate('analyze');var el=document.getElementById('analyze-text');"
                + "if(el){el.value=t;el.dispatchEvent(new Event('input'));}return true;})("
                + JSONObject.quote(pendingShare) + ")";
        web.evaluateJavascript(js, ok -> {
            if ("true".equals(ok)) pendingShare = null;   // else retry after login page loads
        });
    }

    // ── plumbing ─────────────────────────────────────────────────
    @Override
    protected void onActivityResult(int req, int result, Intent data) {
        if (req == REQ_FILE && fileCallback != null) {
            fileCallback.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(result, data));
            fileCallback = null;
            return;
        }
        super.onActivityResult(req, result, data);
    }

    private void handleBack() {
        if (web.canGoBack()) web.goBack();
        else finish();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {   // API < 33
        handleBack();
    }

    private void copyAssetDir(String assetPath, File dest) throws IOException {
        String[] children = getAssets().list(assetPath);
        if (children == null || children.length == 0) {     // a file
            dest.getParentFile().mkdirs();
            try (InputStream in = getAssets().open(assetPath);
                 OutputStream out = new FileOutputStream(dest)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            return;
        }
        dest.mkdirs();
        for (String c : children) copyAssetDir(assetPath + "/" + c, new File(dest, c));
    }

    private static String splash(String msg) {
        return "<html><body style='margin:0;height:100vh;display:flex;flex-direction:column;"
                + "align-items:center;justify-content:center;background:#070b14;color:#7fb2ff;"
                + "font-family:monospace;text-align:center;padding:24px'>"
                + "<div style='font-size:28px;letter-spacing:6px;margin-bottom:12px'>ATSP</div>"
                + "<div style='font-size:13px;color:#8899aa'>" + msg + "</div></body></html>";
    }
}
