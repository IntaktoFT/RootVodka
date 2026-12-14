package com.rootvodka;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Root detection for Android. Call {@link #check(Context, Callback)}: every check runs off the
 * main thread, and the answer comes back once, on the main thread, within about 10 seconds.
 * A check reports ROOTED only when what it saw can only exist on a rooted phone.
 * RootVodka never throws, never blocks and never closes your app: what to do is your call.
 */
public final class RootVodka {
    private RootVodka() { }

    /** ROOTED: a check found root. CLEAN: it ran and found nothing. UNKNOWN: it could not run. */
    public enum Verdict { ROOTED, CLEAN, UNKNOWN }

    /** One check's answer. */
    public static final class Check {
        public final String name;
        public final Verdict verdict;
        /** What the check saw, for your logs. */
        public final String detail;

        Check(String name, Verdict verdict, String detail) {
            this.name = name;
            this.verdict = verdict;
            this.detail = detail;
        }

        @Override public String toString() { return name + "|" + verdict + "|" + detail; }
    }

    /**
     * All answers. {@link #verdict} is ROOTED if any check found root, CLEAN if every check ran
     * and found nothing, and UNKNOWN otherwise (for example before Android 10, where the SELinux
     * checks can't run). CLEAN means no check found root, not that the phone is proven clean.
     */
    public static final class Result {
        public final Verdict verdict;
        public final List<Check> checks;

        Result(List<Check> checks) {
            this.checks = Collections.unmodifiableList(checks);
            boolean unknown = false;
            Verdict v = Verdict.CLEAN;
            for (Check c : checks) {
                if (c.verdict == Verdict.ROOTED) v = Verdict.ROOTED;
                else if (c.verdict == Verdict.UNKNOWN) unknown = true;
            }
            this.verdict = v == Verdict.ROOTED ? v : unknown ? Verdict.UNKNOWN : Verdict.CLEAN;
        }
    }

    public interface Callback { void onResult(Result result); }

    static final long TIMEOUT_MS = 10000;
    static final List<String> ZYGOTE_CHECKS = Arrays.asList(
        "selinux_root_types", "selinux_root_rules", "selinux_permissive_root", "selinux_label_write");

    /**
     * Runs every check and calls back once, on the main thread. Safe to call from any thread.
     * In an isolated process it does nothing and never calls back: isolated processes can't run
     * the checks. That includes RootVodka's own helper process, where Android runs your
     * Application.onCreate too.
     */
    public static void check(Context context, Callback callback) {
        if (isIsolated()) return;
        Context app = context.getApplicationContext();
        new Run(app != null ? app : context, callback).start();
    }

    // One check() call: the main-process check on a background thread, the SELinux checks in the
    // app zygote (through ZygoteChecks.Host), and a timeout. Whichever finishes last delivers.
    static final class Run implements ServiceConnection, Runnable {
        final Context context;
        final Callback callback;
        final Handler main = new Handler(Looper.getMainLooper());
        final List<Check> checks = new ArrayList<Check>();
        int pending = 2;
        boolean bound, connected, delivered;

        Run(Context context, Callback callback) {
            this.context = context;
            this.callback = callback;
        }

        void start() {
            new Thread(new Runnable() {
                @Override public void run() { add(Collections.singletonList(magiskTraces())); }
            }, "rootvodka").start();
            main.post(new Runnable() {
                @Override public void run() { bindZygote(); }
            });
            main.postDelayed(this, TIMEOUT_MS);
        }

        void bindZygote() {
            if (Build.VERSION.SDK_INT < 29) { add(unknown("needs Android 10")); return; }
            try {
                // Not under the lock: bindService is a call into the system. Nothing can deliver
                // meanwhile: the zygote answer and the timeout both run on this (main) thread.
                boolean b = context.bindService(new Intent(context, ZygoteChecks.Host.class), this, Context.BIND_AUTO_CREATE);
                synchronized (this) { bound = b; }
                if (!b) {
                    try { context.unbindService(this); } catch (Throwable ignored) { }   // Android asks for this even on failure
                    add(unknown("bindService failed"));
                }
            } catch (Throwable t) { add(unknown("bindService: " + t)); }
        }

        @Override public void onServiceConnected(ComponentName name, IBinder service) {
            synchronized (this) {   // Android calls this again if it restarts the helper process
                if (connected || delivered) return;
                connected = true;
            }
            Parcel q = Parcel.obtain(), r = Parcel.obtain();
            List<Check> got = new ArrayList<Check>();
            try {
                service.transact(IBinder.FIRST_CALL_TRANSACTION, q, r, 0);
                String lines = r.readString();
                if (lines == null) {
                    got = unknown("the app zygote did not run RootVodka (does the app declare its own zygotePreloadName?)");
                } else {
                    for (String line : lines.split("\n")) {
                        String[] f = line.split("\\|", 3);
                        if (f.length == 3) got.add(new Check(f[0], Verdict.valueOf(f[1]), f[2]));
                    }
                }
            } catch (Throwable t) { got = unknown("app zygote: " + t); }
            finally { q.recycle(); r.recycle(); }
            add(got);
        }

        @Override public void onServiceDisconnected(ComponentName name) { }

        // Timeout: deliver what we have; whatever did not answer is UNKNOWN.
        @Override public void run() { deliver(); }

        synchronized void add(List<Check> got) {
            if (delivered) return;
            checks.addAll(got);
            if (--pending == 0) deliver();
        }

        synchronized void deliver() {
            if (delivered) return;
            delivered = true;
            main.removeCallbacks(this);
            if (bound) { try { context.unbindService(this); } catch (Throwable ignored) { } bound = false; }
            List<String> have = new ArrayList<String>();
            for (Check c : checks) have.add(c.name);
            if (!have.contains("magisk_traces")) checks.add(new Check("magisk_traces", Verdict.UNKNOWN, "no answer in time"));
            for (String n : ZYGOTE_CHECKS) if (!have.contains(n)) checks.add(new Check(n, Verdict.UNKNOWN, "no answer in time"));
            final Result result = new Result(new ArrayList<Check>(checks));
            main.post(new Runnable() {
                @Override public void run() { callback.onResult(result); }
            });
        }
    }

    static boolean isIsolated() {
        if (Build.VERSION.SDK_INT >= 28) return android.os.Process.isIsolated();
        return android.os.Process.myUid() % 100000 >= 99000;   // isolated uids: 99000-99999
    }

    static List<Check> unknown(String why) {
        List<Check> l = new ArrayList<Check>();
        for (String n : ZYGOTE_CHECKS) l.add(new Check(n, Verdict.UNKNOWN, why));
        return l;
    }

    // Magisk, APatch or KernelSU mounts in this app's own mount table, or Magisk's files.
    static Check magiskTraces() {
        List<String> hits = new ArrayList<String>();
        int lines = 0;
        BufferedReader r = null;
        try {
            r = new BufferedReader(new FileReader("/proc/self/mountinfo"));
            for (String line; (line = r.readLine()) != null; ) {
                lines++;
                int sep = line.indexOf(" - ");
                String[] tail = sep < 0 ? new String[0] : line.substring(sep + 3).split(" ");   // fstype source options
                String source = tail.length > 1 ? tail[1] : "";
                if (line.contains("magisk") || line.contains("/adb/modules")
                        || source.equalsIgnoreCase("KSU") || source.equalsIgnoreCase("APatch")) {
                    hits.add(line.length() > 120 ? line.substring(0, 120) : line);
                }
            }
        } catch (Throwable t) {
            return new Check("magisk_traces", Verdict.UNKNOWN, "mountinfo unreadable: " + t);
        } finally {
            try { if (r != null) r.close(); } catch (Throwable ignored) { }
        }
        if (lines == 0) return new Check("magisk_traces", Verdict.UNKNOWN, "mountinfo empty");
        for (String f : new String[]{"/system/bin/magisk", "/system/bin/magiskpolicy", "/sbin/.magisk"}) {
            try { if (new File(f).exists()) hits.add(f); } catch (Throwable ignored) { }
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hits.size() && i < 3; i++) sb.append(i > 0 ? ", " : "").append(hits.get(i));
        return new Check("magisk_traces", hits.isEmpty() ? Verdict.CLEAN : Verdict.ROOTED, sb.toString());
    }
}
