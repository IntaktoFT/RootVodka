package com.rootvodka;

import android.annotation.TargetApi;
import android.app.Service;
import android.app.ZygotePreload;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.FileDescriptor;
import java.util.ArrayList;
import java.util.List;

/**
 * The SELinux checks. They run in the app's own app zygote (Android 10+), which the manifest
 * declares with android:zygotePreloadName plus an isolated service with useAppZygote="true".
 * No permission is needed. The app zygote may ask the kernel about the loaded SELinux policy;
 * the app's normal process and its isolated processes may not (EACCES). Magisk, APatch and
 * KernelSU must add their own types and rules to that policy to work, and hiding files, mounts
 * or properties does not remove them.
 */
@TargetApi(29)
public class ZygoteChecks implements ZygotePreload {
    static final String FS = "/sys/fs/selinux/";
    static final String UNKNOWN_TYPE = "u:r:rootvodka_no_such_type:s0";
    static final String APP = "u:r:untrusted_app:s0";
    // Types only root tools add (LSPosed's too: it needs root). u:r:su:s0 is left out:
    // stock user builds define it.
    static final String[] ROOT_TYPES = {"u:r:magisk:s0", "u:r:magisk_client:s0", "u:r:ksu:s0", "u:r:apatch:s0",
        "u:r:zygisk:s0", "u:object_r:magisk_file:s0", "u:object_r:magisk_log_file:s0", "u:object_r:ksu_file:s0",
        "u:object_r:apatch_file:s0", "u:object_r:lsposed_file:s0", "u:object_r:xposed_data:s0"};
    // Rules stock Android never grants, which root tools add: {source, target, class, permission}.
    // Not "app may call su" and not "su is permissive": userdebug builds (adb root) grant both.
    static final String[][] ROOT_RULES = {
        {APP, "u:r:magisk:s0", "binder", "call"},
        {APP, "u:r:ksu:s0", "binder", "call"},
        {"u:r:magisk:s0", "u:object_r:system_file:s0", "file", "write"},
        {"u:r:ksu:s0", "u:object_r:system_file:s0", "file", "write"},
        {"u:r:su:s0", "u:object_r:system_file:s0", "file", "write"},
        {"u:r:su:s0", "u:r:su:s0", "capability", "sys_admin"},
        {"u:r:su:s0", "u:object_r:kernel:s0", "security", "load_policy"},
    };
    static final String[] ROOT_DOMAINS = {"magisk", "ksu", "apatch"};

    @Override public void doPreload(ApplicationInfo appInfo) {
        StringBuilder out = new StringBuilder();
        try { rootTypes(out); } catch (Throwable t) { line(out, "selinux_root_types", "UNKNOWN", t.toString()); }
        try { rootRules(out); } catch (Throwable t) { line(out, "selinux_root_rules", "UNKNOWN", t.toString()); }
        try { labelWrite(out); } catch (Throwable t) { line(out, "selinux_label_write", "UNKNOWN", t.toString()); }
        Host.results = out.toString();
    }

    // Does the loaded policy know a type only root tools add? /sys/fs/selinux/context answers
    // EINVAL for an unknown context. Controls: an unknown type must fail, a stock type must pass.
    static void rootTypes(StringBuilder out) {
        String unknown = transact("context", UNKNOWN_TYPE), known = transact("context", APP);
        String controls = "controls unknown=" + unknown + " known=" + known.split(" ")[0];
        if (!unknown.equals("EINVAL") || !known.startsWith("OK")) { line(out, "selinux_root_types", "UNKNOWN", controls); return; }
        List<String> found = new ArrayList<String>();
        for (String t : ROOT_TYPES) if (transact("context", t).startsWith("OK")) found.add(type(t));
        line(out, "selinux_root_types", verdict(!found.isEmpty()), "found=" + found + " " + controls);
    }

    // Asks the policy (/sys/fs/selinux/access) about rules stock Android never grants, and whether
    // a root process type is permissive (SELinux logs its actions but never blocks them).
    // Controls: one rule stock allows, one it denies.
    static void rootRules(StringBuilder out) {
        String yes = access(APP, "u:r:system_server:s0", "binder", "call");
        String no = access(APP, "u:r:kernel:s0", "binder", "call");
        String controls = "controls allowed=" + yes + " denied=" + no;
        if (!yes.startsWith("allowed") || !no.startsWith("denied")) {
            line(out, "selinux_root_rules", "UNKNOWN", controls);
            line(out, "selinux_permissive_root", "UNKNOWN", controls);
            return;
        }
        List<String> allowed = new ArrayList<String>();
        for (String[] r : ROOT_RULES)
            if (access(r[0], r[1], r[2], r[3]).startsWith("allowed")) allowed.add(type(r[0]) + ">" + type(r[1]) + ":" + r[2] + "." + r[3]);
        line(out, "selinux_root_rules", verdict(!allowed.isEmpty()), "allowed=" + allowed + " " + controls);
        List<String> permissive = new ArrayList<String>();
        for (String d : ROOT_DOMAINS) {
            String c = "u:r:" + d + ":s0";
            if (access(c, c, "process", "fork").endsWith("permissive")) permissive.add(d);
        }
        line(out, "selinux_permissive_root", verdict(!permissive.isEmpty()), "permissive=" + permissive);
    }

    // Writes each root type to a thread's own label file. The kernel answers EINVAL for a type
    // the policy doesn't know, and another error for one it knows. Same question as rootTypes,
    // through a different kernel path. It runs on a throwaway thread: even a write the kernel
    // accepted would relabel only that thread, never the app zygote.
    static void labelWrite(StringBuilder out) throws InterruptedException {
        final StringBuilder sub = new StringBuilder();
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                String node = "/proc/thread-self/attr/current";
                String unknown = write(node, UNKNOWN_TYPE), known = write(node, APP);
                String controls = "controls unknown=" + unknown + " known=" + known;
                if (!unknown.equals("EINVAL") || known.equals("EINVAL") || known.equals("OK")) {
                    line(sub, "selinux_label_write", "UNKNOWN", controls);
                    return;
                }
                List<String> found = new ArrayList<String>();
                for (String type : ROOT_TYPES) if (!write(node, type).equals("EINVAL")) found.add(type(type));
                line(sub, "selinux_label_write", verdict(!found.isEmpty()), "found=" + found + " " + controls);
            }
        }, "rootvodka-label");
        t.start();
        t.join(5000);
        synchronized (sub) {
            if (sub.length() == 0) line(out, "selinux_label_write", "UNKNOWN", "no answer");
            else out.append(sub);
        }
    }

    // Returns "allowed" or "denied" (plus " permissive"), or the error name.
    static String access(String src, String dst, String cls, String perm) {
        try {
            int index = Integer.parseInt(text(read(FS + "class/" + cls + "/index")));
            int bit = 1 << (Integer.parseInt(text(read(FS + "class/" + cls + "/perms/" + perm))) - 1);
            String r = transact("access", src + " " + dst + " " + index + " " + Integer.toHexString(bit));
            if (!r.startsWith("OK ")) return r;
            String[] f = r.substring(3).trim().split("\\s+");   // allowed decided auditallow auditdeny seqno flags
            boolean ok = (Long.parseLong(f[0], 16) & bit) != 0;
            boolean permissive = f.length > 5 && (Long.parseLong(f[5], 16) & 1) != 0;
            return (ok ? "allowed" : "denied") + (permissive ? " permissive" : "");
        } catch (Throwable t) { return "ERR " + t; }
    }

    // selinuxfs transaction file: write a request, read the answer from the same descriptor.
    static String transact(String file, String request) {
        FileDescriptor fd = null;
        try {
            fd = Os.open(FS + file, OsConstants.O_RDWR, 0);
            byte[] q = request.getBytes("UTF-8");
            Os.write(fd, q, 0, q.length);
            byte[] a = new byte[256];
            int n = Os.pread(fd, a, 0, a.length, 0);
            return "OK " + new String(a, 0, Math.max(n, 0), "UTF-8").replace("\u0000", "").trim();
        } catch (ErrnoException e) { return OsConstants.errnoName(e.errno); }
        catch (Throwable t) { return "ERR " + t; }
        finally { close(fd); }
    }

    static String write(String path, String s) {
        FileDescriptor fd = null;
        try {
            fd = Os.open(path, OsConstants.O_WRONLY, 0);
            byte[] b = s.getBytes("UTF-8");
            Os.write(fd, b, 0, b.length);
            return "OK";
        } catch (ErrnoException e) { return OsConstants.errnoName(e.errno); }
        catch (Throwable t) { return "ERR " + t; }
        finally { close(fd); }
    }

    static byte[] read(String path) {
        FileDescriptor fd = null;
        try {
            fd = Os.open(path, OsConstants.O_RDONLY, 0);
            byte[] b = new byte[64];
            int n = Os.read(fd, b, 0, b.length);
            byte[] r = new byte[Math.max(n, 0)];
            System.arraycopy(b, 0, r, 0, r.length);
            return r;
        } catch (Throwable t) { return null; }
        finally { close(fd); }
    }

    static void close(FileDescriptor fd) { try { if (fd != null) Os.close(fd); } catch (Throwable ignored) { } }
    static String text(byte[] b) { return b == null ? "?" : new String(b).replace("\u0000", "").trim(); }
    static String type(String context) { return context.split(":")[2]; }
    static String verdict(boolean hit) { return hit ? "ROOTED" : "CLEAN"; }
    static void line(StringBuilder out, String check, String verdict, String detail) {
        synchronized (out) {
            out.append(check).append('|').append(verdict).append('|').append(detail.replace('\n', ' ')).append('\n');
        }
    }

    /**
     * The service RootVodka binds to start the app zygote. It runs in a process forked from the
     * app zygote, so it still holds what doPreload stored, and hands it to the app.
     */
    public static class Host extends Service {
        static String results;

        @Override public IBinder onBind(Intent intent) {
            return new Binder() {
                @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                    if (code != FIRST_CALL_TRANSACTION) return false;
                    reply.writeString(results);
                    return true;
                }
            };
        }
    }
}
