package com.rootvodka.probe;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

// RootVodka probe. Runs RootVodka's root checks, then an exact copy of RootBeer's
// (RootBeerReplica), then the SELinux checks in the app's own app zygote (ZygoteChecks),
// from an ordinary app with no permissions.
// Logs: RV|<check>|<DETECTED|CLEAN|INCONCLUSIVE|INFO>|<detail>
public class Probe extends Activity {
    static final String T = "RV";

    // Also declared in the manifest's <queries>, or Android 11+ hides them from the app.
    static final String[] ROOT_MANAGERS = {"com.topjohnwu.magisk", "io.github.huskydg.magisk",
        "io.github.vvb2060.magisk", "me.weishu.kernelsu", "me.bmax.apatch", "eu.chainfire.supersu",
        "com.noshufou.android.su", "com.koushikdutta.superuser"};

    static void log(String check, String res, String detail) { Log.i(T, check + "|" + res + "|" + detail); }
    static String verdict(boolean hit) { return hit ? "DETECTED" : "CLEAN"; }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        log("device", "INFO", Build.MANUFACTURER + "/" + Build.MODEL + " sdk=" + Build.VERSION.SDK_INT
            + " selinux=" + firstLine("/proc/self/attr/current"));
        Map<String, String> props = props();
        Boolean chipUnlocked = null, propsUnlocked = null;
        try { chipUnlocked = attestation(); } catch (Throwable t) { log("attestation", "INCONCLUSIVE", t.toString()); }
        try { propsUnlocked = bootProperties(props); } catch (Throwable t) { log("boot_properties", "INCONCLUSIVE", t.toString()); }
        chipVsProperties(chipUnlocked, propsUnlocked);
        try { rootManagerApp(); } catch (Throwable t) { log("root_manager_app", "INCONCLUSIVE", t.toString()); }
        try { magiskTraces(); } catch (Throwable t) { log("magisk_traces", "INCONCLUSIVE", t.toString()); }
        // Off the main thread: Android throws NetworkOnMainThreadException for socket reads there.
        Thread nl = new Thread(new Runnable() { @Override public void run() {
            try { netlinkAnswered(); } catch (Throwable t) { log("netlink_answered", "INCONCLUSIVE", t.toString()); }
        } });
        nl.start();
        try { nl.join(5000); } catch (InterruptedException ignored) { }
        try { RootBeerReplica.run(this); } catch (Throwable t) { log("rootbeer", "INCONCLUSIVE", t.toString()); }
        zygoteChecks();
    }

    // Binds ZygoteChecks.Host, which starts the app zygote, and logs what its checks found.
    void zygoteChecks() {
        if (Build.VERSION.SDK_INT < 29) { log("app_zygote", "INCONCLUSIVE", "needs Android 10"); done(); return; }
        conn = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName n, IBinder s) {
                Parcel q = Parcel.obtain(), r = Parcel.obtain();
                try {
                    s.transact(IBinder.FIRST_CALL_TRANSACTION, q, r, 0);
                    String res = r.readString();
                    if (res == null) log("app_zygote", "INCONCLUSIVE", "preload did not run");
                    else for (String line : res.split("\n")) if (!line.isEmpty()) Log.i(T, line);
                } catch (Throwable t) { log("app_zygote", "INCONCLUSIVE", t.toString()); }
                finally { q.recycle(); r.recycle(); }
                done();
            }
            @Override public void onServiceDisconnected(ComponentName n) { }
        };
        if (!bindService(new Intent(this, ZygoteChecks.Host.class), conn, BIND_AUTO_CREATE)) {
            log("app_zygote", "INCONCLUSIVE", "bindService failed"); done(); return;
        }
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override public void run() { if (!finished) { log("app_zygote", "INCONCLUSIVE", "no answer in 10 s"); done(); } }
        }, 10000);
    }

    ServiceConnection conn;
    boolean finished;

    void done() {
        if (finished) return;
        finished = true;
        if (conn != null) try { unbindService(conn); } catch (Throwable ignored) { }
        log("done", "OK", "");
        finish();
    }

    // Android 13+ refuses every app the kernel's list of network interfaces (netlink RTM_GETLINK).
    // Our KernelSU phones answered it anyway. Why is unverified.
    void netlinkAnswered() throws Exception {
        FileDescriptor fd = Os.socket(OsConstants.AF_NETLINK, OsConstants.SOCK_RAW, OsConstants.NETLINK_ROUTE);
        int msgs = 0, error = 0;
        try {
            ByteBuffer q = ByteBuffer.allocate(32).order(ByteOrder.nativeOrder());
            q.putInt(32).putShort((short) 18).putShort((short) 0x301).putInt(1).putInt(0);   // nlmsghdr: RTM_GETLINK, REQUEST|DUMP
            try { Os.write(fd, q.array(), 0, 32); }                                           // then ifinfomsg, all zero
            catch (ErrnoException e) { netlinkVerdict(false, "refused=" + OsConstants.errnoName(e.errno)); return; }
            byte[] buf = new byte[16384];
            StructPollfd p = new StructPollfd();
            p.fd = fd;
            p.events = (short) OsConstants.POLLIN;
            boolean end = false;
            for (int k = 0; k < 64 && !end && Os.poll(new StructPollfd[]{p}, 1000) > 0; k++) {
                int n = Os.read(fd, buf, 0, buf.length);
                if (n <= 0) break;
                ByteBuffer m = ByteBuffer.wrap(buf, 0, n).order(ByteOrder.nativeOrder());
                for (int off = 0; off + 16 <= n; ) {
                    int len = m.getInt(off), type = m.getShort(off + 4) & 0xffff;
                    if (type == 3) { end = true; break; }                                                  // NLMSG_DONE
                    if (type == 2) { error = off + 20 <= n ? m.getInt(off + 16) : -1; end = true; break; }  // NLMSG_ERROR
                    msgs++;
                    if (len < 16) break;
                    off += (len + 3) & ~3;
                }
            }
        } finally { Os.close(fd); }
        if (msgs > 0) netlinkVerdict(true, "messages=" + msgs);
        else if (error != 0) netlinkVerdict(false, "error=" + (error < 0 ? OsConstants.errnoName(-error) : "" + error));
        else log("netlink_answered", "INCONCLUSIVE", "no reply");
    }

    static void netlinkVerdict(boolean answered, String detail) {
        if (Build.VERSION.SDK_INT < 33) log("netlink_answered", "INFO", detail + " (counts from Android 13)");
        else log("netlink_answered", verdict(answered), detail);
    }

    // Hardware key attestation: the secure chip signs a certificate describing the boot state.
    // Returns true when the chip reports an unlocked bootloader or a failed/unverified boot.
    // A locked bootloader running a self-signed OS (e.g. GrapheneOS) is not root.
    Boolean attestation() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        kpg.initialize(new KeyGenParameterSpec.Builder("rv", KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge("rootvodka-challenge".getBytes())
            .build());
        kpg.generateKeyPair();
        Certificate[] chain = ks.getCertificateChain("rv");
        byte[] ext = ((X509Certificate) chain[0]).getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
        if (ext == null) { log("attestation", "INCONCLUSIVE", "no attestation extension, chainLen=" + chain.length); return null; }
        byte[] kd = value(ext, 0);                        // OCTET STRING -> KeyDescription
        String level = secName(securityLevel(kd));
        RootOfTrust rot = RootOfTrust.find(kd);
        if (rot == null) { log("attestation", "INCONCLUSIVE", "no RootOfTrust, level=" + level); return null; }
        boolean unlocked = !rot.locked || rot.state >= 2;
        log("attestation", verdict(unlocked), "level=" + level + " chainLen=" + chain.length
            + " deviceLocked=" + rot.locked + " verifiedBootState=" + vbName(rot.state)
            + " bootKey=" + hex(rot.key) + " bootHash=" + hex(rot.hash));
        // A real chip reports an all-zero boot key once the bootloader is unlocked.
        log("boot_key_zero", rot.key == null ? "INCONCLUSIVE" : verdict(allZero(rot.key)), "bootKey=" + hex(rot.key));
        return unlocked;
    }

    // RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN,
    //   verifiedBootState ENUMERATED, verifiedBootHash OCTET STRING (attestation v3+) },
    // tagged [704] in the hardware-enforced list (DER tag bytes BF 85 40).
    static final class RootOfTrust {
        byte[] key, hash;
        boolean locked;
        int state = -1;

        static RootOfTrust find(byte[] b) {
            for (int i = 0; i + 3 < b.length; i++) {
                if ((b[i] & 0xff) != 0xbf || (b[i + 1] & 0xff) != 0x85 || (b[i + 2] & 0xff) != 0x40) continue;
                int p = i + 3;
                int l = b[p] & 0xff;
                p += l < 0x80 ? 1 : 1 + (l & 0x7f);       // skip the [704] length: p is at the SEQUENCE
                int end = p + headerLen(b, p) + valueLen(b, p);
                int c = p + headerLen(b, p);
                RootOfTrust r = new RootOfTrust();
                r.key = value(b, c);
                c += headerLen(b, c) + valueLen(b, c);
                if ((b[c] & 0xff) == 0x01) { r.locked = b[c + 2] != 0; c += 3; }
                if ((b[c] & 0xff) == 0x0a) { r.state = b[c + 2] & 0xff; c += 3; }
                if (c < end && (b[c] & 0xff) == 0x04) r.hash = value(b, c);
                return r;
            }
            return null;
        }
    }

    // Any of three boot properties says the bootloader is unlocked.
    Boolean bootProperties(Map<String, String> p) {
        String state = p.get("ro.boot.verifiedbootstate");
        String flash = p.get("ro.boot.flash.locked");
        String vbmeta = p.get("ro.boot.vbmeta.device_state");
        String detail = "verifiedbootstate=" + state + " flash.locked=" + flash
            + " vbmeta.device_state=" + vbmeta + " vbmeta.digest=" + p.get("ro.boot.vbmeta.digest");
        if (state == null && flash == null && vbmeta == null) {
            log("boot_properties", "INCONCLUSIVE", "unreadable; " + detail);
            return null;
        }
        boolean unlocked = (state != null && !state.equals("green") && !state.equals("yellow"))
            || "0".equals(flash) || "unlocked".equals(vbmeta);
        log("boot_properties", verdict(unlocked), detail);
        return unlocked;
    }

    // The properties say locked while the chip says
    // unlocked, so something rewrote the properties. Needs both answers.
    static void chipVsProperties(Boolean chipUnlocked, Boolean propsUnlocked) {
        String detail = "chipUnlocked=" + chipUnlocked + " propsUnlocked=" + propsUnlocked;
        if (chipUnlocked == null || propsUnlocked == null) { log("chip_vs_properties", "INCONCLUSIVE", detail); return; }
        log("chip_vs_properties", verdict(chipUnlocked && !propsUnlocked), detail);
    }

    // Is a root manager app installed?
    void rootManagerApp() {
        PackageManager pm = getPackageManager();
        List<String> found = new ArrayList<String>();
        for (String pkg : ROOT_MANAGERS) {
            try { pm.getPackageInfo(pkg, 0); found.add(pkg); } catch (PackageManager.NameNotFoundException e) { /* not installed */ }
        }
        log("root_manager_app", verdict(!found.isEmpty()), "found=" + join(found, 8));
    }

    // Magisk, APatch or KernelSU entries in our own mount table, or Magisk files.
    void magiskTraces() throws Exception {
        List<String> hits = new ArrayList<String>();
        BufferedReader r = new BufferedReader(new FileReader("/proc/self/mountinfo"));
        for (String line; (line = r.readLine()) != null; ) {
            int sep = line.indexOf(" - ");
            String[] tail = sep < 0 ? new String[0] : line.substring(sep + 3).split(" ");  // fstype source options
            if (line.contains("magisk") || line.contains("apatch") || line.contains("/adb/modules")
                    || (tail.length > 1 && tail[1].equals("KSU"))) hits.add(trim(line));
        }
        r.close();
        for (String f : new String[]{"/system/bin/magisk", "/system/bin/magiskpolicy", "/sbin/.magisk"})
            if (new File(f).exists()) hits.add(f);
        log("magisk_traces", verdict(!hits.isEmpty()), join(hits, 3));
    }

    // Every non-empty system property an ordinary app can read, via getprop.
    static Map<String, String> props() {
        Map<String, String> m = new HashMap<String, String>();
        try {
            Process proc = Runtime.getRuntime().exec("getprop");
            BufferedReader r = new BufferedReader(new InputStreamReader(proc.getInputStream()));
            for (String line; (line = r.readLine()) != null; ) {
                int c = line.indexOf("]: [");
                if (line.startsWith("[") && c > 0 && line.endsWith("]")) {
                    String v = line.substring(c + 4, line.length() - 1);
                    if (!v.isEmpty()) m.put(line.substring(1, c), v);
                }
            }
            r.close();
        } catch (Exception e) { log("props", "INCONCLUSIVE", e.toString()); }
        return m;
    }

    // Minimal DER reading.
    static int headerLen(byte[] b, int p) { int l = b[p + 1] & 0xff; return l < 0x80 ? 2 : 2 + (l & 0x7f); }
    static int valueLen(byte[] b, int p) {
        int l = b[p + 1] & 0xff;
        if (l < 0x80) return l;
        int v = 0;
        for (int i = 0; i < (l & 0x7f); i++) v = (v << 8) | (b[p + 2 + i] & 0xff);
        return v;
    }
    static byte[] value(byte[] b, int p) {
        byte[] out = new byte[valueLen(b, p)];
        System.arraycopy(b, p + headerLen(b, p), out, 0, out.length);
        return out;
    }
    // KeyDescription ::= SEQUENCE { attestationVersion INTEGER, attestationSecurityLevel ENUMERATED, ... }
    static int securityLevel(byte[] kd) {
        int c = headerLen(kd, 0);
        c += headerLen(kd, c) + valueLen(kd, c);         // skip attestationVersion
        return (kd[c] & 0xff) == 0x0a ? kd[c + 2] & 0xff : -1;
    }
    static String secName(int v) { return v == 0 ? "SOFTWARE" : v == 1 ? "TRUSTED_ENVIRONMENT" : v == 2 ? "STRONGBOX" : "LVL" + v; }
    static String vbName(int v) { return v == 0 ? "Verified" : v == 1 ? "SelfSigned" : v == 2 ? "Unverified" : v == 3 ? "Failed" : "VB" + v; }

    // Helpers.
    static boolean allZero(byte[] b) { for (byte x : b) if (x != 0) return false; return b.length > 0; }
    static String hex(byte[] b) {
        if (b == null) return "none";
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
    static String firstLine(String path) {
        try { BufferedReader r = new BufferedReader(new FileReader(path)); String s = r.readLine(); r.close(); return s == null ? "?" : s.trim(); }
        catch (Exception e) { return "?"; }
    }
    static String trim(String s) { return s.length() > 120 ? s.substring(0, 120) : s; }
    static String join(List<String> l, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < l.size() && i < max; i++) { if (i > 0) sb.append(","); sb.append(l.get(i)); }
        return sb.toString();
    }
}
