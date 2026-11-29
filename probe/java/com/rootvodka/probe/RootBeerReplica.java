package com.rootvodka.probe;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Scanner;

// Exact replica of RootBeer's checks: same constant lists, same logic, same verdicts.
// Source: https://github.com/scottyab/rootbeer at commit de7bc7b4b09c (Apache-2.0,
// Copyright (C) 2015 Scott Alexander-Bown, Mat Rollings). See NOTICE.
//
// Why a replica instead of the library: it lets the probe log WHAT each check saw, not
// only RootBeer's true/false. Two stand-ins, both noted in the logs:
//  - checkForRootNative() runs C fopen(path,"r"); here a Java FileInputStream makes the
//    same open(O_RDONLY) system call.
//  - detectRootCloakingApps() also treats "native lib loads but can't be read" as a
//    RootCloak tell; only its package-list half is replicated.
//
// Logs: RV|rb_<check>|<true|false>|<detail>
final class RootBeerReplica {

    static final String[] ROOT_APPS = {
        "com.noshufou.android.su", "com.noshufou.android.su.elite", "eu.chainfire.supersu",
        "com.koushikdutta.superuser", "com.thirdparty.superuser", "com.yellowes.su",
        "com.topjohnwu.magisk", "com.kingroot.kinguser", "com.kingo.root",
        "com.smedialink.oneclickroot", "com.zhiqupk.root.global", "com.alephzain.framaroot"};

    static final String[] DANGEROUS_APPS = {
        "com.koushikdutta.rommanager", "com.koushikdutta.rommanager.license",
        "com.dimonvideo.luckypatcher", "com.chelpus.lackypatch", "com.ramdroid.appquarantine",
        "com.ramdroid.appquarantinepro", "com.android.vending.billing.InAppBillingService.COIN",
        "com.android.vending.billing.InAppBillingService.LUCK", "com.chelpus.luckypatcher",
        "com.blackmartalpha", "org.blackmart.market", "com.allinone.free", "com.repodroid.app",
        "org.creeplays.hack", "com.baseappfull.fwd", "com.zmapp", "com.dv.marketmod.installer",
        "org.mobilism.android", "com.android.wp.net.log", "com.android.camera.update",
        "cc.madkite.freedom", "com.solohsu.android.edxp.manager", "org.meowcat.edxposed.manager",
        "com.xmodgame", "com.cih.game_cih", "com.charles.lpoqasert", "catch_.me_.if_.you_.can_"};

    static final String[] CLOAKING_APPS = {
        "com.devadvance.rootcloak", "com.devadvance.rootcloakplus",
        "de.robv.android.xposed.installer", "com.saurik.substrate",
        "com.zachspong.temprootremovejb", "com.amphoras.hidemyroot",
        "com.amphoras.hidemyrootadfree", "com.formyhm.hiderootPremium", "com.formyhm.hideroot"};

    static final String[] SU_PATHS = {
        "/data/local/", "/data/local/bin/", "/data/local/xbin/", "/sbin/", "/su/bin/",
        "/system/bin/", "/system/bin/.ext/", "/system/bin/failsafe/", "/system/sd/xbin/",
        "/system/usr/we-need-root/", "/system/xbin/", "/system_ext/bin/", "/cache/", "/data/", "/dev/"};

    static final String[] NOT_WRITABLE = {
        "/system", "/system/bin", "/system/sbin", "/system/xbin", "/vendor/bin", "/sbin", "/etc"};

    static void run(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        String[] paths = paths();

        boolean mgmt    = packages("rb_root_management_apps", pm, ROOT_APPS, "");
        boolean danger  = packages("rb_dangerous_apps", pm, DANGEROUS_APPS, "");
        packages("rb_root_cloaking_apps", pm, CLOAKING_APPS, " (package half only; not in isRooted)");
        boolean su      = binary("rb_su_binary", paths, "su");
        boolean magisk  = binary("rb_magisk_binary", paths, "magisk");
        binary("rb_busybox_binary", paths, "busybox");          // only in isRootedWithBusyBoxCheck
        boolean tk      = testKeys();
        boolean props   = dangerousProps();
        boolean rw      = rwPaths();
        boolean which   = suExists();
        boolean nat     = nativeOpen(paths);

        // Same OR as RootBeer.isRooted() at the pinned commit.
        boolean rooted = mgmt || danger || su || props || rw || tk || which || nat || magisk;
        Probe.log("rb_isRooted", String.valueOf(rooted), "OR of the 9 checks isRooted() uses");
    }

    // Const.getPaths(): the fixed list plus every $PATH entry (with a trailing '/').
    static String[] paths() {
        List<String> p = new ArrayList<String>();
        for (String s : SU_PATHS) p.add(s);
        String env = System.getenv("PATH");
        if (env != null && !env.isEmpty()) for (String s : env.split(":")) {
            if (!s.endsWith("/")) s = s + "/";
            if (!p.contains(s)) p.add(s);
        }
        return p.toArray(new String[0]);
    }

    static boolean packages(String name, PackageManager pm, String[] list, String note) {
        List<String> found = new ArrayList<String>();
        for (String pkg : list) {
            try { pm.getPackageInfo(pkg, 0); found.add(pkg); }
            catch (PackageManager.NameNotFoundException e) { /* RootBeer: not installed */ }
        }
        Probe.log(name, String.valueOf(!found.isEmpty()),
            "checked=" + list.length + " found=" + Probe.join(found, 10) + note);
        return !found.isEmpty();
    }

    static boolean binary(String name, String[] paths, String file) {
        List<String> found = new ArrayList<String>();
        for (String dir : paths) if (new File(dir, file).exists()) found.add(dir + file);
        Probe.log(name, String.valueOf(!found.isEmpty()), "paths=" + paths.length + " found=" + Probe.join(found, 10));
        return !found.isEmpty();
    }

    static boolean testKeys() {
        boolean r = Build.TAGS != null && Build.TAGS.contains("test-keys");
        Probe.log("rb_test_keys", String.valueOf(r), "Build.TAGS=" + Build.TAGS);
        return r;
    }

    static boolean dangerousProps() {
        String[] lines = exec(new String[]{"getprop"});
        if (lines == null) { Probe.log("rb_dangerous_props", "false", "getprop unreadable (RootBeer assumes false)"); return false; }
        String[][] bad = {{"ro.debuggable", "1"}, {"ro.secure", "0"}};
        List<String> hits = new ArrayList<String>();
        for (String line : lines) for (String[] kv : bad)
            if (line.contains(kv[0]) && line.contains("[" + kv[1] + "]")) hits.add(line.trim());
        Probe.log("rb_dangerous_props", String.valueOf(!hits.isEmpty()), "propLines=" + lines.length + " hits=" + Probe.join(hits, 5));
        return !hits.isEmpty();
    }

    static boolean rwPaths() {
        String[] lines = exec(new String[]{"mount"});
        if (lines == null) { Probe.log("rb_rw_paths", "false", "mount unreadable (RootBeer assumes false)"); return false; }
        boolean newFormat = Build.VERSION.SDK_INT > Build.VERSION_CODES.M;
        List<String> hits = new ArrayList<String>();
        for (String line : lines) {
            String[] a = line.split(" ");
            if ((newFormat && a.length < 6) || (!newFormat && a.length < 4)) continue;
            String mp = newFormat ? a[2] : a[1];
            String opts = newFormat ? a[5].replace("(", "").replace(")", "") : a[3];
            for (String guard : NOT_WRITABLE) if (mp.equalsIgnoreCase(guard))
                for (String o : opts.split(",")) if (o.equalsIgnoreCase("rw")) { hits.add(mp); break; }
        }
        Probe.log("rb_rw_paths", String.valueOf(!hits.isEmpty()), "mountLines=" + lines.length + " rw=" + Probe.join(hits, 10));
        return !hits.isEmpty();
    }

    static boolean suExists() {
        Process p = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"which", "su"});
            String out = new BufferedReader(new InputStreamReader(p.getInputStream())).readLine();
            Probe.log("rb_su_exists", String.valueOf(out != null), "which su -> " + out);
            return out != null;
        } catch (Throwable t) {
            Probe.log("rb_su_exists", "false", "exec failed: " + t.getClass().getSimpleName());
            return false;
        } finally { if (p != null) p.destroy(); }
    }

    static boolean nativeOpen(String[] paths) {
        List<String> opened = new ArrayList<String>();
        for (String dir : paths) {
            try { new FileInputStream(dir + "su").close(); opened.add(dir + "su"); } catch (Throwable t) { /* not visible */ }
        }
        Probe.log("rb_root_native", String.valueOf(!opened.isEmpty()),
            "open(O_RDONLY) stand-in for native fopen; paths=" + paths.length + " opened=" + Probe.join(opened, 10));
        return !opened.isEmpty();
    }

    // RootBeer's propsReader()/mountReader(): whole stdout, split on newlines; null on failure.
    static String[] exec(String[] cmd) {
        try {
            InputStream in = Runtime.getRuntime().exec(cmd).getInputStream();
            if (in == null) return null;
            return new Scanner(in).useDelimiter("\\A").next().split("\n");
        } catch (java.io.IOException e) { return null; }
          catch (NoSuchElementException e) { return null; }
    }
}
