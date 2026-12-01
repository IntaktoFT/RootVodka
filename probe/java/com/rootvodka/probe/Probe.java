package com.rootvodka.probe;

import android.app.Activity;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;

import com.rootvodka.RootVodka;

import java.util.List;

// RootVodka probe: runs an exact copy of RootBeer's checks (RootBeerReplica), then the RootVodka
// library, from an ordinary app with no permissions.
// Logs: RV|<check>|<result>|<detail>, ending with RV|done|OK|
public class Probe extends Activity {
    static final String T = "RV";

    static void log(String check, String res, String detail) { Log.i(T, check + "|" + res + "|" + detail); }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        log("device", "INFO", Build.MANUFACTURER + "/" + Build.MODEL + " sdk=" + Build.VERSION.SDK_INT);
        try { RootBeerReplica.run(this); } catch (Throwable t) { log("rootbeer", "UNKNOWN", t.toString()); }
        final long start = System.nanoTime();
        RootVodka.check(this, new RootVodka.Callback() {
            @Override public void onResult(RootVodka.Result r) {
                for (RootVodka.Check c : r.checks) log(c.name, c.verdict.name(), c.detail);
                log("rootvodka", r.verdict.name(), "ms=" + (System.nanoTime() - start) / 1000000);
                log("done", "OK", "");
                finish();
            }
        });
    }

    static String join(List<String> l, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < l.size() && i < max; i++) { if (i > 0) sb.append(","); sb.append(l.get(i)); }
        return sb.toString();
    }
}
