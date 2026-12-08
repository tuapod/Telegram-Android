package org.telegram.messenger;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.Base64;
import android.util.Log;

import org.telegram.tgnet.ConnectionsManager;
import org.telegram.utils.proxy.ProxySettings;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Built-in automatic proxy.
 *
 * Fetches public MTProto proxy lists, adds the best ones to Telegram's own
 * proxy list and enables them automatically, so the app stays usable in
 * censored networks without any external VPN application.
 *
 * Behavior:
 *  - 3 seconds after app start it fetches fresh public MTProto proxy lists
 *    (verified sources on GitHub), adds them to SharedConfig.proxyList.
 *  - It then tests up to 6 candidates through the real MTProto handshake
 *    (ConnectionsManager.checkProxy) and enables the fastest working one.
 *  - Every 5 minutes a watchdog runs: if the connection is up it does nothing,
 *    otherwise it re-tests and rotates to the next proxy automatically.
 */
public class BuiltinProxy {

    private static final String TAG = "BuiltinProxy";
    private static final String PREFS_NAME = "builtin_proxy";
    private static final long LIST_REFRESH_MS = 6L * 60 * 60 * 1000; // refresh proxy list every 6 hours
    private static final long WATCHDOG_TICK_S = 300L;               // watchdog every 5 minutes
    private static final long CHECK_TIMEOUT_S = 12L;                // max wait for proxy tests
    private static final int TEST_BATCH = 6;                        // proxies tested per tick

    private static final String[] LIST_URLS = {
            "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt",
            "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
            "https://mtpro.xyz/api/?type=mtproto",
    };

    private static final Pattern LINK_PATTERN = Pattern.compile(
            "proxy\\?server=([^&\\s\"'<>]+)&port=(\\d+)&secret=([^&\\s\"'<>]+)");
    private static final Pattern JSON_OBJECT_PATTERN = Pattern.compile("\\{[^{}]*\\}");

    private static final AtomicBoolean started = new AtomicBoolean(false);
    private static int rotationIndex;

    public static void onAppCreate(Context context) {
        if (!started.compareAndSet(false, true)) {
            return;
        }
        ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor();
        executor.scheduleWithFixedDelay(BuiltinProxy::tick, 3, WATCHDOG_TICK_S, TimeUnit.SECONDS);
    }

    private static void tick() {
        try {
            if (SharedConfig.isProxyEnabled() && isConnected()) {
                return;
            }
            SharedPreferences prefs = ApplicationLoader.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            SharedConfig.loadProxyList();
            if (SharedConfig.proxyList.isEmpty() || System.currentTimeMillis() - prefs.getLong("list_time", 0) > LIST_REFRESH_MS) {
                refreshProxyList(prefs);
            }
            pickAndEnable();
        } catch (Throwable t) {
            Log.e(TAG, "tick failed", t);
        }
    }

    private static void refreshProxyList(SharedPreferences prefs) {
        for (String listUrl : LIST_URLS) {
            String text = httpGet(listUrl);
            if (TextUtils.isEmpty(text)) {
                continue;
            }
            ArrayList<ProxySettings> parsed = parseList(text);
            int added = 0;
            for (ProxySettings settings : parsed) {
                if (settings.isValid() && settings.getType() == ProxySettings.Type.MTPROTO) {
                    SharedConfig.addProxy(new SharedConfig.ProxyInfo(settings));
                    added++;
                }
            }
            if (added > 0) {
                prefs.edit().putLong("list_time", System.currentTimeMillis()).apply();
                return;
            }
        }
    }

    private static ArrayList<ProxySettings> parseList(String text) {
        final ArrayList<ProxySettings> result = new ArrayList<>();
        // 1) tg://proxy?... / https://t.me/proxy?... links
        Matcher link = LINK_PATTERN.matcher(text);
        while (link.find() && result.size() < 60) {
            try {
                String uri = "tg://proxy?server=" + link.group(1) + "&port=" + link.group(2) + "&secret=" + link.group(3);
                ProxySettings settings = ProxySettings.fromUri(Uri.parse(uri));
                if (settings != null && settings.isValid()) {
                    result.add(settings);
                }
            } catch (Throwable ignore) {
            }
        }
        if (!result.isEmpty()) {
            return result;
        }
        // 2) JSON lists (mtpro.xyz style: [{"host":"..","port":443,"secret":".."}, ...])
        Matcher object = JSON_OBJECT_PATTERN.matcher(text);
        while (object.find() && result.size() < 60) {
            String chunk = object.group();
            String host = jsonField(chunk, "host");
            String secret = jsonField(chunk, "secret");
            String port = jsonField(chunk, "port");
            if (TextUtils.isEmpty(host) || TextUtils.isEmpty(secret) || TextUtils.isEmpty(port)) {
                continue;
            }
            try {
                ProxySettings settings = ProxySettings.builder()
                        .setType(ProxySettings.Type.MTPROTO)
                        .setAddress(host)
                        .setPort(Integer.parseInt(port))
                        .setSecret(normalizeSecret(secret))
                        .build();
                if (settings.isValid()) {
                    result.add(settings);
                }
            } catch (Throwable ignore) {
            }
        }
        return result;
    }

    private static String jsonField(String chunk, String field) {
        Matcher m = Pattern.compile("\"" + field + "\"\\s*:\\s*(?:\"([^\"]*)\"|([0-9]+))").matcher(chunk);
        if (m.find()) {
            return m.group(1) != null ? m.group(1) : m.group(2);
        }
        return null;
    }

    private static String normalizeSecret(String secret) {
        String s = secret.trim();
        if (s.matches("[0-9a-fA-F]{16,}")) {
            return s;
        }
        try {
            byte[] decoded = Base64.decode(s.replace('-', '+').replace('_', '/'), Base64.DEFAULT);
            StringBuilder sb = new StringBuilder(decoded.length * 2);
            for (byte b : decoded) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Throwable t) {
            return s;
        }
    }

    private static void pickAndEnable() {
        final ArrayList<SharedConfig.ProxyInfo> candidates = new ArrayList<>(SharedConfig.proxyList);
        if (candidates.isEmpty()) {
            return;
        }
        candidates.sort((a, b) -> {
            if (a.available != b.available) {
                return a.available ? -1 : 1;
            }
            return Long.compare(a.ping, b.ping);
        });

        final int tested = Math.min(TEST_BATCH, candidates.size());
        final CountDownLatch latch = new CountDownLatch(tested);
        for (int i = 0; i < tested; i++) {
            final SharedConfig.ProxyInfo info = candidates.get(i);
            info.checking = true;
            try {
                ConnectionsManager.getInstance(account()).checkProxy(info.settings, time -> {
                    info.checking = false;
                    info.availableCheckTime = SystemClock.elapsedRealtime();
                    if (time == -1) {
                        info.available = false;
                        info.ping = 0;
                    } else {
                        info.ping = time;
                        info.available = true;
                    }
                    latch.countDown();
                });
            } catch (Throwable t) {
                info.checking = false;
                latch.countDown();
            }
        }
        try {
            latch.await(CHECK_TIMEOUT_S, TimeUnit.SECONDS);
        } catch (InterruptedException ignore) {
        }
        SharedConfig.saveProxyList();

        SharedConfig.ProxyInfo best = null;
        for (SharedConfig.ProxyInfo info : candidates) {
            if (info.available && (best == null || info.ping < best.ping)) {
                best = info;
            }
        }
        if (best == null && !SharedConfig.proxyList.isEmpty()) {
            // nothing passed the test: rotate through the list as a fallback
            rotationIndex = (rotationIndex + 1) % SharedConfig.proxyList.size();
            best = SharedConfig.proxyList.get(rotationIndex);
        }
        if (best != null) {
            enable(best);
        }
    }

    private static void enable(SharedConfig.ProxyInfo info) {
        try {
            SharedConfig.addProxy(info);
            SharedConfig.currentProxy = info;
            SharedPreferences.Editor editor = MessagesController.getGlobalMainSettings().edit();
            info.settings.toSharedPreferences(editor);
            editor.putBoolean("proxy_enabled", true);
            editor.commit();
            ConnectionsManager.setProxySettings(true, info.settings);
            Log.d(TAG, "proxy enabled: " + info.settings.getAddress() + ":" + info.settings.getPort());
        } catch (Throwable t) {
            Log.e(TAG, "enable failed", t);
        }
    }

    private static boolean isConnected() {
        try {
            int state = ConnectionsManager.getInstance(account()).getConnectionState();
            return state == ConnectionsManager.ConnectionStateConnected
                    || state == ConnectionsManager.ConnectionStateUpdating;
        } catch (Throwable t) {
            return false;
        }
    }

    private static int account() {
        try {
            return UserConfig.selectedAccount;
        } catch (Throwable t) {
            return 0;
        }
    }

    private static String httpGet(String url) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(15000);
            connection.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36");
            if (connection.getResponseCode() != 200) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line).append('\n');
                }
            }
            return sb.toString();
        } catch (Throwable t) {
            Log.w(TAG, "fetch failed: " + url);
            return null;
        } finally {
            if (connection != null) {
                try {
                    connection.disconnect();
                } catch (Throwable ignore) {
                }
            }
        }
    }
}
